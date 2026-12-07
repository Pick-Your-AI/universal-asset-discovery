"""Encrypted database backup, manifest generator, and atomic snapshot store (UAD-E17-WP18-T01, #1295).

Governs and executes offline-verifiable encrypted database backups conforming to
``ops/backup/backup-policy.yaml``:
- Captures consistency point (LSN / WAL archive or logical snapshot), migration
  version from ``public.uad_migration_ledger``, source revision, encrypted backup
  digest (``ciphertext_sha256``), retention class (``platform_backups``), and
  strict UTC timestamps.
- Encrypts backup payloads using pure-stdlib RFC 8439 ChaCha20-Poly1305 AEAD with
  metadata bound into Additional Authenticated Data (AAD), storing only KMS/Vault
  references (never raw key bytes) in manifests, logs, and receipts.
- Stages backups and promotes ``latest_known_good.json`` atomically only after
  checksum verification and test decryption succeed; interrupted exports or
  verification errors clean staging and leave the prior known-good snapshot and
  last retained manifest completely intact.
- Enforces three-collection isolation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), least-privilege ``uad_backup_reader`` role checks, and
  fixture hygiene (no ``user_data`` records or production keys in fixtures).

Python 3.12+ standard library only; 100% offline.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import struct
from typing import Any
import zlib

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_PATH = REPO_ROOT / "ops" / "backup" / "backup-policy.yaml"
DEFAULT_FIXTURE_PATH = REPO_ROOT / "ops" / "backup" / "e17-wp18-backup-fixtures.json"

THREE_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
REQUIRED_TABLES: tuple[str, ...] = (
    "user_data.tenants",
    "user_data.devices",
    "user_data.raw_envelopes",
    "user_data.observations",
    "hardware_catalog.hardware_products",
    "software_catalog.software_releases",
)
FORBIDDEN_CATALOG_COLUMNS: frozenset[str] = frozenset(
    {"serial", "serial_number", "unit_serial", "device_id", "tenant_id", "raw_payload", "raw_value"}
)
ALLOWED_BACKUP_ROLE = "uad_backup_reader"
FORBIDDEN_BACKUP_ROLES: frozenset[str] = frozenset(
    {
        "uad_tenant_reader",
        "uad_ingest_writer",
        "uad_raw_envelope_reader",
        "uad_hw_catalog_writer",
        "uad_sw_catalog_writer",
        "uad_catalog_reader",
        "uad_app_reader",
        "uad_migrator",
    }
)
ALLOWED_AEAD_SCHEMES: tuple[str, ...] = ("chacha20-poly1305", "aes-256-gcm", "age-x25519")
ALLOWED_ENVIRONMENTS: tuple[str, ...] = ("local_test", "staging", "production")
REQUIRED_RETENTION_CLASS = "platform_backups"
MANIFEST_VERSION = "1.0.0"
RECEIPT_VERSION = "1.0.0"
MAGIC_ENVELOPE_HEADER = b"UADB1"

UTC_TS_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)$"
)
LSN_RE = re.compile(r"^[0-9A-F]{1,8}/[0-9A-F]{1,8}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_REF_RE = re.compile(r"^(kms|vault)://[a-z0-9][a-z0-9-]*/[A-Za-z0-9/_.:-]+$")
DISPOSABLE_DB_RE = re.compile(r"^uad_backup_test_[a-z0-9_]+$")

SECRET_KEY_RE = re.compile(
    r"(?:^|_|-)(?:password|passphrase|secret|private_?key|access_?key|api_?key|"
    r"auth_?token|access_?token|refresh_?token|token|dek|kek|data_?key|"
    r"key_?material|plaintext_?key|credential)(?:$|_|-)",
    re.I,
)
SECRET_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE )?KEY-----"), "PEM key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(r"\b(?:sk|rk)[-_]live_[A-Za-z0-9]{10,}\b"), "live secret key"),
    (re.compile(r"postgres(?:ql)?://[^\s/:@]+:[^\s@]+@", re.I), "PostgreSQL credential URI"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "JWT"),
)
LONG_OPAQUE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{44,}$")
DIGEST_OR_REF_FIELD_RE = re.compile(
    r"(?:sha256|_lsn|^lsn$|_ref$|source_revision|backup_id|migration_version|wal_archive_ref)",
    re.I,
)
FORBIDDEN_FIXTURE_USER_DATA_KEYS: frozenset[str] = frozenset(
    {"unit_serial", "serial_number", "email", "phone", "ip_address", "mac_address", "raw_payload", "raw_value"}
)
FORBIDDEN_FIXTURE_KEY_REF_PREFIXES: tuple[str, ...] = (
    "kms://prod",
    "kms://live",
    "vault://prod",
    "vault://live",
)
ALLOWED_SYNTHETIC_KEY_REF_PREFIXES: tuple[str, ...] = (
    "kms://synthetic-",
    "kms://example-",
    "kms://test-",
    "vault://synthetic-",
    "vault://example-",
    "vault://test-",
)


class BackupPolicyError(ValueError):
    """Raised when backup policy, manifest, role, or target validation fails."""


class BackupInterruptedError(RuntimeError):
    """Raised when an export or encryption operation is interrupted mid-flight."""


class BackupVerificationError(ValueError):
    """Raised when checksum, AEAD authentication, key custody, or digest check fails."""


# ---------------------------------------------------------------------------
# Stdlib YAML subset parser (supports ops/backup/backup-policy.yaml)
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_yaml_scalar(raw: str) -> Any:
    token = raw.strip()
    if token == "[]":
        return []
    if token == "{}":
        return {}
    if token in ("null", "~", ""):
        return None
    if token == "true":
        return True
    if token == "false":
        return False
    if (token.startswith('"') and token.endswith('"')) or (
        token.startswith("'") and token.endswith("'")
    ):
        if token.startswith('"'):
            return json.loads(token)
        return token[1:-1].replace("''", "'")
    if re.fullmatch(r"-?\d+", token):
        return int(token)
    if re.fullmatch(r"-?\d+\.\d+", token):
        return float(token)
    return token


def _has_mapping_colon(content: str) -> bool:
    in_single = False
    in_double = False
    for idx, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                return True
    return False


def _split_yaml_kv(content: str) -> tuple[str, str | None]:
    in_single = False
    in_double = False
    for idx, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = content[:idx].strip()
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = str(_parse_yaml_scalar(key))
                rest = content[idx + 1 :].strip()
                return key, (rest if rest != "" else None)
    raise BackupPolicyError(f"Invalid YAML mapping line: {content!r}")


def parse_yaml_subset(text: str) -> dict[str, Any]:
    """Parse a clean YAML subset (mappings, sequences, scalars) using stdlib only."""
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        stripped = _strip_yaml_comment(raw_line).rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        if "\t" in stripped[:indent]:
            raise BackupPolicyError("Tabs are not allowed in YAML indentation")
        tokens.append((indent, stripped.lstrip(" ")))

    if not tokens:
        return {}

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        if tokens[index][1].startswith("- "):
            return parse_seq(index, expected_indent)
        return parse_map(index, expected_indent)

    def parse_seq(index: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(tokens):
            indent, content = tokens[index]
            if indent < seq_indent:
                break
            if indent > seq_indent or not content.startswith("- "):
                break
            after = content[2:].strip()
            if after == "":
                index += 1
                if index < len(tokens) and tokens[index][0] > seq_indent:
                    val, index = parse_block(index, tokens[index][0])
                    items.append(val)
                else:
                    items.append(None)
            elif _has_mapping_colon(after):
                k, v = _split_yaml_kv(after)
                entry: dict[str, Any] = {}
                if v is not None:
                    entry[k] = _parse_yaml_scalar(v)
                    index += 1
                else:
                    index += 1
                    if index < len(tokens) and tokens[index][0] > seq_indent + 2:
                        val, index = parse_block(index, tokens[index][0])
                        entry[k] = val
                    else:
                        entry[k] = None
                while index < len(tokens) and tokens[index][0] == seq_indent + 2 and not tokens[index][1].startswith("- "):
                    mk, mv = _split_yaml_kv(tokens[index][1])
                    if mv is not None:
                        entry[mk] = _parse_yaml_scalar(mv)
                        index += 1
                    else:
                        index += 1
                        if index < len(tokens) and tokens[index][0] > seq_indent + 2:
                            val, index = parse_block(index, tokens[index][0])
                            entry[mk] = val
                        else:
                            entry[mk] = None
                items.append(entry)
            else:
                items.append(_parse_yaml_scalar(after))
                index += 1
        return items, index

    def parse_map(index: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(tokens):
            indent, content = tokens[index]
            if indent < map_indent:
                break
            if indent > map_indent or content.startswith("- "):
                break
            key, rest = _split_yaml_kv(content)
            index += 1
            if rest is not None:
                mapping[key] = _parse_yaml_scalar(rest)
            elif index < len(tokens) and tokens[index][0] > map_indent:
                val, index = parse_block(index, tokens[index][0])
                mapping[key] = val
            elif index < len(tokens) and tokens[index][0] == map_indent and tokens[index][1].startswith("- "):
                val, index = parse_seq(index, map_indent)
                mapping[key] = val
            else:
                mapping[key] = None
        return mapping, index

    parsed, final_idx = parse_block(0, tokens[0][0])
    if final_idx != len(tokens) or not isinstance(parsed, dict):
        raise BackupPolicyError("Top-level backup policy YAML must be a single mapping")
    return parsed


def load_backup_policy(path: Path = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    """Load and parse ``ops/backup/backup-policy.yaml``."""
    return parse_yaml_subset(path.read_text(encoding="utf-8"))


def validate_backup_policy(policy: Mapping[str, Any]) -> list[str]:
    """Return validation issues for a backup policy dict (empty means valid)."""
    issues: list[str] = []
    if policy.get("schema_version") != "1.0.0":
        issues.append("schema_version must be '1.0.0'")
    if policy.get("work_item") != "UAD-E17-WP18-T01":
        issues.append("work_item must be 'UAD-E17-WP18-T01'")
    if policy.get("issue_ref") != 1295:
        issues.append("issue_ref must be 1295")
    if policy.get("synthetic_only") is not True:
        issues.append("synthetic_only must be true")
    if policy.get("operational_approval_granted") is not False:
        issues.append("operational_approval_granted must be false")

    arch = policy.get("architectural_invariants") or {}
    if tuple(arch.get("three_collections") or ()) != THREE_COLLECTIONS:
        issues.append(f"architectural_invariants.three_collections must be {list(THREE_COLLECTIONS)}")
    if arch.get("unit_records_confined_to") != "user_data":
        issues.append("architectural_invariants.unit_records_confined_to must be 'user_data'")
    if arch.get("preserve_source_payload_lineage") is not True:
        issues.append("architectural_invariants.preserve_source_payload_lineage must be true")
    if arch.get("keep_unverified_fields_explicit") is not True:
        issues.append("architectural_invariants.keep_unverified_fields_explicit must be true")
    if arch.get("passive_discovery_only") is not True:
        issues.append("architectural_invariants.passive_discovery_only must be true")
    if arch.get("compute_opt_in_required") is not True:
        issues.append("architectural_invariants.compute_opt_in_required must be true")
    if arch.get("compute_execution_controls_present") is not False:
        issues.append("architectural_invariants.compute_execution_controls_present must be false")

    db_target = policy.get("database_target") or {}
    if tuple(db_target.get("required_schemas") or ()) != THREE_COLLECTIONS:
        issues.append(f"database_target.required_schemas must be {list(THREE_COLLECTIONS)}")
    if tuple(db_target.get("required_tables") or ()) != REQUIRED_TABLES:
        issues.append(f"database_target.required_tables must be {list(REQUIRED_TABLES)}")
    if db_target.get("migration_ledger_table") != "public.uad_migration_ledger":
        issues.append("database_target.migration_ledger_table must be 'public.uad_migration_ledger'")
    if db_target.get("single_platform_schedule") is not True:
        issues.append("database_target.single_platform_schedule must be true")
    if db_target.get("per_tenant_schedules_allowed") is not False:
        issues.append("database_target.per_tenant_schedules_allowed must be false")

    roles = policy.get("roles") or {}
    if roles.get("backup_role") != ALLOWED_BACKUP_ROLE:
        issues.append(f"roles.backup_role must be {ALLOWED_BACKUP_ROLE!r}")
    privs = roles.get("backup_role_privileges") or {}
    if privs.get("bypassrls") is not True or privs.get("write_privileges_allowed") is not False:
        issues.append("roles.backup_role_privileges must require bypassrls=true and write_privileges_allowed=false")
    if ALLOWED_BACKUP_ROLE in (roles.get("forbidden_backup_roles") or []):
        issues.append("uad_backup_reader must not be in forbidden_backup_roles")

    retention = policy.get("retention") or {}
    if retention.get("required_retention_class") != REQUIRED_RETENTION_CLASS:
        issues.append(f"retention.required_retention_class must be {REQUIRED_RETENTION_CLASS!r}")
    if retention.get("in_place_mutation_allowed") is not False:
        issues.append("retention.in_place_mutation_allowed must be false")

    ts = policy.get("timestamps") or {}
    if ts.get("timezone_required") != "UTC" or ts.get("reject_naive_timestamps") is not True:
        issues.append("timestamps must require UTC and reject naive timestamps")

    enc = policy.get("encryption") or {}
    if enc.get("require_encrypted_artifact") is not True or enc.get("allow_plaintext_fallback") is not False:
        issues.append("encryption must require encrypted artifacts with zero plaintext fallback")
    if enc.get("default_scheme") not in ALLOWED_AEAD_SCHEMES:
        issues.append("encryption.default_scheme must be an approved AEAD scheme")
    custody = enc.get("key_custody") or {}
    if not (
        custody.get("separate_key_ref_from_storage") is True
        and custody.get("forbid_raw_key_bytes_in_manifest") is True
        and custody.get("forbid_raw_key_bytes_in_logs") is True
        and custody.get("forbid_raw_key_bytes_in_receipts") is True
    ):
        issues.append("encryption.key_custody must keep raw key bytes out of manifests, logs, and receipts")

    atomic = policy.get("atomic_snapshot_protocol") or {}
    on_fail = atomic.get("on_failure") or {}
    if not (
        atomic.get("promote_only_after_verify_and_test_decrypt") is True
        and on_fail.get("preserve_prior_known_good_snapshot") is True
        and on_fail.get("preserve_last_retained_manifest") is True
    ):
        issues.append("atomic_snapshot_protocol must preserve prior known-good snapshot and manifest on failure")

    hygiene = policy.get("fixture_hygiene") or {}
    if not (
        hygiene.get("keep_user_data_out_of_fixtures") is True
        and hygiene.get("keep_production_keys_out_of_fixtures") is True
    ):
        issues.append("fixture_hygiene must forbid user_data and production keys in fixture artifacts")

    return issues


# ---------------------------------------------------------------------------
# Pure Python stdlib RFC 8439 ChaCha20-Poly1305 AEAD
# ---------------------------------------------------------------------------


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be 12 bytes")
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    initial = [*constants, *key_words, counter & 0xFFFFFFFF, *nonce_words]
    working = initial.copy()
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    out_words = [(working[i] + initial[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out_words)


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    blk_counter = counter
    while offset < len(data):
        block = _chacha20_block(key, blk_counter, nonce)
        chunk = data[offset : offset + 64]
        for idx, b in enumerate(chunk):
            out[offset + idx] = b ^ block[idx]
        offset += 64
        blk_counter += 1
    return bytes(out)


def _poly1305_mac(one_time_key: bytes, msg: bytes) -> bytes:
    if len(one_time_key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")
    r_bytes = bytearray(one_time_key[:16])
    r_bytes[3] &= 15
    r_bytes[7] &= 15
    r_bytes[11] &= 15
    r_bytes[15] &= 15
    r_bytes[4] &= 252
    r_bytes[8] &= 252
    r_bytes[12] &= 252
    r = int.from_bytes(r_bytes, "little")
    s = int.from_bytes(one_time_key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for pos in range(0, len(msg), 16):
        block = msg[pos : pos + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    tag = (acc + s) & ((1 << 128) - 1)
    return tag.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def chacha20_poly1305_seal(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> tuple[bytes, bytes]:
    """Encrypt and authenticate plaintext per RFC 8439 ChaCha20-Poly1305."""
    otk = _chacha20_block(key, 0, nonce)[:32]
    ciphertext = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ciphertext + _pad16(ciphertext) + struct.pack("<QQ", len(aad), len(ciphertext))
    tag = _poly1305_mac(otk, mac_data)
    return ciphertext, tag


def chacha20_poly1305_open(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Verify tag and decrypt ciphertext per RFC 8439 ChaCha20-Poly1305."""
    if len(tag) != 16:
        raise BackupVerificationError("AEAD tag length must be 16 bytes")
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ciphertext + _pad16(ciphertext) + struct.pack("<QQ", len(aad), len(ciphertext))
    expected_tag = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected_tag, tag):
        raise BackupVerificationError("AEAD authentication tag mismatch")
    return _chacha20_xor(key, 1, nonce, ciphertext)


def seal_archive_envelope(
    plaintext: bytes,
    key: bytes,
    aad: bytes,
    *,
    nonce: bytes | None = None,
) -> bytes:
    """Wrap plaintext into an authenticated binary archive envelope."""
    actual_nonce = nonce if nonce is not None else secrets.token_bytes(12)
    if len(actual_nonce) != 12:
        raise ValueError("Envelope nonce must be 12 bytes")
    ciphertext, tag = chacha20_poly1305_seal(key, actual_nonce, plaintext, aad=aad)
    return MAGIC_ENVELOPE_HEADER + actual_nonce + ciphertext + tag


def open_archive_envelope(envelope: bytes, key: bytes, aad: bytes) -> bytes:
    """Verify and decrypt an authenticated binary archive envelope."""
    min_len = len(MAGIC_ENVELOPE_HEADER) + 12 + 16
    if len(envelope) < min_len or not envelope.startswith(MAGIC_ENVELOPE_HEADER):
        raise BackupVerificationError("Invalid or truncated encrypted archive envelope")
    nonce_start = len(MAGIC_ENVELOPE_HEADER)
    nonce = envelope[nonce_start : nonce_start + 12]
    ciphertext = envelope[nonce_start + 12 : -16]
    tag = envelope[-16:]
    return chacha20_poly1305_open(key, nonce, ciphertext, tag, aad=aad)


# ---------------------------------------------------------------------------
# Key custody ring (external to manifests, receipts, and logs)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyEntry:
    """Synthetic or KMS-backed key reference entry in an external custody ring."""

    provider: str
    key_ref: str
    key_version: str
    key_bytes: bytes
    status: str = "active"  # active | decrypt_only_authorized | revoked_unavailable
    wrapped_key_ref: str | None = None


class SyntheticKeyRing:
    """In-memory key custody ring keeping raw key bytes separate from artifacts."""

    def __init__(self, entries: list[KeyEntry] | tuple[KeyEntry, ...] = ()) -> None:
        self._entries: dict[tuple[str, str], KeyEntry] = {}
        for entry in entries:
            self.register(entry)

    def register(self, entry: KeyEntry) -> None:
        if not KEY_REF_RE.fullmatch(entry.key_ref):
            raise BackupPolicyError(f"Invalid key_ref format: {entry.key_ref!r}")
        if len(entry.key_bytes) != 32:
            raise BackupPolicyError("AEAD key_bytes must be exactly 32 bytes")
        if entry.status not in ("active", "decrypt_only_authorized", "revoked_unavailable"):
            raise BackupPolicyError(f"Unsupported key status: {entry.status!r}")
        self._entries[(entry.key_ref, entry.key_version)] = entry

    def get_for_encrypt(self, key_ref: str, key_version: str) -> KeyEntry:
        entry = self._entries.get((key_ref, key_version))
        if entry is None:
            raise BackupVerificationError(f"Missing encryption key for {key_ref}@{key_version}")
        if entry.status != "active":
            raise BackupVerificationError(
                f"Encryption key {key_ref}@{key_version} is not active ({entry.status})"
            )
        return entry

    def get_for_decrypt(self, key_ref: str, key_version: str) -> KeyEntry:
        entry = self._entries.get((key_ref, key_version))
        if entry is None:
            raise BackupVerificationError(f"Missing decryption key for {key_ref}@{key_version}")
        if entry.status == "revoked_unavailable":
            raise BackupVerificationError(
                f"Decryption key {key_ref}@{key_version} is revoked_unavailable"
            )
        return entry


# ---------------------------------------------------------------------------
# Hashing, timestamps, LSN, and secret / fixture hygiene scanners
# ---------------------------------------------------------------------------


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_utc_timestamp(value: str, field_name: str = "timestamp") -> datetime:
    if not isinstance(value, str) or not UTC_TS_RE.fullmatch(value):
        raise BackupPolicyError(f"{field_name} must be a strict UTC ISO-8601 timestamp ending in Z or +00:00")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None or dt.utcoffset() != timezone.utc.utcoffset(dt):
        raise BackupPolicyError(f"{field_name} must have UTC offset")
    return dt


def parse_lsn(value: str) -> int:
    if not isinstance(value, str) or not LSN_RE.fullmatch(value):
        raise BackupPolicyError(f"Invalid PostgreSQL LSN format: {value!r}")
    hi, lo = value.split("/")
    return (int(hi, 16) << 32) + int(lo, 16)


def find_secrets(document: Any, path: str = "$") -> list[str]:
    """Scan any manifest, receipt, log, or fixture for secret-like keys or values."""
    findings: list[str] = []
    if isinstance(document, Mapping):
        for key, value in document.items():
            key_str = str(key)
            child = f"{path}.{key_str}"
            if SECRET_KEY_RE.search(key_str):
                findings.append(f"{child}: secret-like field name")
            if isinstance(value, str):
                findings.extend(_scan_string_value(child, key_str, value))
            else:
                findings.extend(find_secrets(value, child))
    elif isinstance(document, list):
        for idx, item in enumerate(document):
            findings.extend(find_secrets(item, f"{path}[{idx}]"))
    elif isinstance(document, str):
        findings.extend(_scan_string_value(path, "", document))
    return findings


def _scan_string_value(path: str, key_name: str, value: str) -> list[str]:
    hits: list[str] = []
    for rx, label in SECRET_VALUE_PATTERNS:
        if rx.search(value):
            hits.append(f"{path}: {label}")
    if not DIGEST_OR_REF_FIELD_RE.search(key_name) and LONG_OPAQUE_RE.fullmatch(value):
        hits.append(f"{path}: long opaque value (possible key material)")
    return hits


def assert_fixture_clean(fixture: Any) -> list[str]:
    """Verify a fixture artifact contains zero secrets, zero user_data rows, and zero production keys."""
    issues = list(find_secrets(fixture, "$"))

    def walk(node: Any, path: str) -> None:
        if isinstance(node, Mapping):
            for k, v in node.items():
                ks = str(k)
                child = f"{path}.{ks}"
                if ks.lower() in FORBIDDEN_FIXTURE_USER_DATA_KEYS:
                    issues.append(f"{child}: user_data-sensitive field forbidden in fixture")
                if ks == "key_ref" and isinstance(v, str):
                    lower_v = v.lower()
                    if any(lower_v.startswith(p) for p in FORBIDDEN_FIXTURE_KEY_REF_PREFIXES):
                        issues.append(f"{child}: production key_ref forbidden in fixture ({v})")
                    elif not any(lower_v.startswith(p) for p in ALLOWED_SYNTHETIC_KEY_REF_PREFIXES):
                        issues.append(f"{child}: fixture key_ref must use synthetic/example/test prefix ({v})")
                if ks == "user_data_rows" and isinstance(v, list) and len(v) > 0:
                    issues.append(f"{child}: live or sample user_data rows must not be embedded in fixture")
                walk(v, child)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, f"{path}[{idx}]")

    walk(fixture, "$")
    return issues


# ---------------------------------------------------------------------------
# Disposable database target (offline SQLite three-schema + optional PG 16)
# ---------------------------------------------------------------------------


class DisposableDatabaseTarget:
    """Offline disposable three-collection database with migration ledger & role checks.

    Models ``user_data``, ``hardware_catalog``, ``software_catalog``, and
    ``public.uad_migration_ledger`` in SQLite for deterministic offline testing
    without requiring a network socket or running container.
    """

    def __init__(
        self,
        db_name: str = "uad_backup_test_primary",
        *,
        server_version: str = "16.8",
        migration_version: str = "20261207_001_three_collections",
        source_revision: str = "git-synthetic-rev-0001",
    ) -> None:
        if not DISPOSABLE_DB_RE.fullmatch(db_name):
            raise BackupPolicyError(
                f"Refusing non-disposable database target {db_name!r}; must match ^uad_backup_test_[a-z0-9_]+$"
            )
        self.db_name = db_name
        self.server_version = server_version
        self.migration_version = migration_version
        self.source_revision = source_revision
        self._conn = sqlite3.connect(":memory:")
        self._conn.row_factory = sqlite3.Row
        self._lsn_counter = 0x3000028
        self._txid_counter = 1000
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE public_uad_migration_ledger (
                version TEXT PRIMARY KEY,
                applied_at_utc TEXT NOT NULL,
                checksum TEXT NOT NULL
            );
            CREATE TABLE user_data__tenants (
                tenant_id TEXT PRIMARY KEY,
                label TEXT NOT NULL
            );
            CREATE TABLE user_data__devices (
                device_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                platform TEXT NOT NULL,
                compute_opt_in INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE user_data__raw_envelopes (
                envelope_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                raw_digest TEXT NOT NULL
            );
            CREATE TABLE user_data__observations (
                observation_id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                source_record_id TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                collector_version TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                catalog_id TEXT,
                match_confidence REAL,
                unverified INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE hardware_catalog__hardware_products (
                catalog_id TEXT PRIMARY KEY,
                manufacturer TEXT NOT NULL,
                model_name TEXT NOT NULL,
                revision TEXT NOT NULL,
                verification_state TEXT NOT NULL
            );
            CREATE TABLE software_catalog__software_releases (
                catalog_id TEXT PRIMARY KEY,
                publisher TEXT NOT NULL,
                product_name TEXT NOT NULL,
                version TEXT NOT NULL,
                spdx_license TEXT NOT NULL
            );
            """
        )
        cur.execute(
            "INSERT INTO public_uad_migration_ledger(version, applied_at_utc, checksum) VALUES (?, ?, ?)",
            (
                self.migration_version,
                "2026-12-07T00:00:00Z",
                hashlib.sha256(self.migration_version.encode("utf-8")).hexdigest(),
            ),
        )
        self._conn.commit()

    def seed_synthetic_three_collections(self) -> None:
        """Populate synthetic records preserving strict three-collection boundaries."""
        cur = self._conn.cursor()
        cur.execute(
            "INSERT OR IGNORE INTO user_data__tenants(tenant_id, label) VALUES (?, ?)",
            ("00000000-0000-4000-8000-000000000001", "synthetic-tenant-alpha"),
        )
        cur.execute(
            "INSERT OR IGNORE INTO user_data__devices(device_id, tenant_id, platform, compute_opt_in) VALUES (?, ?, ?, ?)",
            ("00000000-0000-4000-8000-000000000101", "00000000-0000-4000-8000-000000000001", "linux", 0),
        )
        cur.execute(
            """
            INSERT OR IGNORE INTO user_data__raw_envelopes(
                envelope_id, device_id, source_id, source_record_id,
                observed_at, ingested_at, collector_version, schema_version, raw_digest
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "00000000-0000-4000-8000-000000000301",
                "00000000-0000-4000-8000-000000000101",
                "00000000-0000-4000-8000-000000000201",
                "synthetic-src-rec-001",
                "2026-12-07T01:00:00Z",
                "2026-12-07T01:00:05Z",
                "0.1.0-synthetic",
                "1.0.0",
                hashlib.sha256(b"synthetic-raw-envelope-001").hexdigest(),
            ),
        )
        cur.execute(
            """
            INSERT OR IGNORE INTO user_data__observations(
                observation_id, device_id, tenant_id, source_id, source_record_id,
                observed_at, ingested_at, collector_version, schema_version,
                catalog_id, match_confidence, unverified
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "00000000-0000-4000-8000-000000000401",
                "00000000-0000-4000-8000-000000000101",
                "00000000-0000-4000-8000-000000000001",
                "00000000-0000-4000-8000-000000000201",
                "synthetic-src-rec-001",
                "2026-12-07T01:00:00Z",
                "2026-12-07T01:00:05Z",
                "0.1.0-synthetic",
                "1.0.0",
                None,
                None,
                1,
            ),
        )
        cur.execute(
            """
            INSERT OR IGNORE INTO hardware_catalog__hardware_products(
                catalog_id, manufacturer, model_name, revision, verification_state
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                "00000000-0000-4000-8000-000000000501",
                "SyntheticSilicon",
                "ExampleCompute-X1",
                "unknown",
                "unverified",
            ),
        )
        cur.execute(
            """
            INSERT OR IGNORE INTO software_catalog__software_releases(
                catalog_id, publisher, product_name, version, spdx_license
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                "00000000-0000-4000-8000-000000000601",
                "SyntheticProject",
                "example-agent",
                "1.0.0",
                "MIT",
            ),
        )
        self._conn.commit()

    def mutate_synthetic_observation(self, obs_id: str, observed_at: str) -> None:
        """Insert an additional synthetic observation to advance database state."""
        cur = self._conn.cursor()
        cur.execute(
            """
            INSERT INTO user_data__observations(
                observation_id, device_id, tenant_id, source_id, source_record_id,
                observed_at, ingested_at, collector_version, schema_version,
                catalog_id, match_confidence, unverified
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                obs_id,
                "00000000-0000-4000-8000-000000000101",
                "00000000-0000-4000-8000-000000000001",
                "00000000-0000-4000-8000-000000000201",
                f"synthetic-src-{obs_id[-4:]}",
                observed_at,
                observed_at,
                "0.1.0-synthetic",
                "1.0.0",
                None,
                None,
                1,
            ),
        )
        self._conn.commit()
        self._lsn_counter += 0x100
        self._txid_counter += 1

    def query_migration_version(self) -> str:
        cur = self._conn.cursor()
        row = cur.execute(
            "SELECT version FROM public_uad_migration_ledger ORDER BY applied_at_utc DESC LIMIT 1"
        ).fetchone()
        if row is None:
            raise BackupPolicyError("public.uad_migration_ledger has no applied migration version")
        return str(row["version"])

    def export_snapshot(
        self,
        *,
        role: str,
        method: str = "base_backup_with_wal",
        consistent_at_utc: str | None = None,
        inject_failure: str | None = None,
    ) -> dict[str, Any]:
        """Export three-collection snapshot as ``uad_backup_reader`` (or fail closed)."""
        if role != ALLOWED_BACKUP_ROLE:
            raise BackupPolicyError(
                f"Role {role!r} is not permitted to export backups; required role is {ALLOWED_BACKUP_ROLE!r}"
            )
        ts_utc = consistent_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        parse_utc_timestamp(ts_utc, "consistent_at_utc")

        start_lsn = f"0/{self._lsn_counter:X}"
        self._lsn_counter += 0x80
        stop_lsn = f"0/{self._lsn_counter:X}"
        self._txid_counter += 1

        if inject_failure == "interrupted_export":
            raise BackupInterruptedError("Simulated interrupted export during pg_dump/basebackup stream")

        tables_data: dict[str, list[dict[str, Any]]] = {}
        table_summaries: list[dict[str, Any]] = []
        cur = self._conn.cursor()
        for full_name in REQUIRED_TABLES:
            schema, table = full_name.split(".", 1)
            sql_name = f"{schema}__{table}"
            rows = [dict(r) for r in cur.execute(f"SELECT * FROM {sql_name} ORDER BY 1").fetchall()]
            if schema in ("hardware_catalog", "software_catalog"):
                for row in rows:
                    bad_cols = FORBIDDEN_CATALOG_COLUMNS & set(row)
                    if bad_cols:
                        raise BackupPolicyError(
                            f"Catalog table {full_name} contains forbidden unit columns: {sorted(bad_cols)}"
                        )
            tables_data[full_name] = rows
            table_summaries.append(
                {
                    "schema": schema,
                    "table": table,
                    "rows": len(rows),
                    "sha256": canonical_sha256(rows),
                }
            )

        if method == "base_backup_with_wal":
            consistency_point: dict[str, Any] = {
                "method": method,
                "start_lsn": start_lsn,
                "stop_lsn": stop_lsn,
                "wal_archive_ref": f"wal-archive://synthetic/{self.db_name}",
                "consistent_at_utc": ts_utc,
            }
        elif method == "logical_dump":
            consistency_point = {
                "method": method,
                "snapshot_at_utc": ts_utc,
                "lsn_at_start": start_lsn,
                "snapshot_txid": str(self._txid_counter),
            }
        else:
            raise BackupPolicyError(f"Unsupported backup method: {method!r}")

        return {
            "db_name": self.db_name,
            "server_version": self.server_version,
            "migration_version": self.query_migration_version(),
            "source_revision": self.source_revision,
            "consistency_point": consistency_point,
            "schemas": list(THREE_COLLECTIONS),
            "table_summaries": table_summaries,
            "tables_data": tables_data,
        }

    def close(self) -> None:
        self._conn.close()


# ---------------------------------------------------------------------------
# Manifest & receipt validation
# ---------------------------------------------------------------------------


def _build_aad(
    *,
    backup_id: str,
    environment: str,
    migration_version: str,
    retention_class: str,
    key_ref: str,
    key_version: str,
) -> bytes:
    return canonical_json_bytes(
        {
            "backup_id": backup_id,
            "environment": environment,
            "migration_version": migration_version,
            "retention_class": retention_class,
            "key_ref": key_ref,
            "key_version": key_version,
        }
    )


def validate_backup_manifest(
    manifest: Mapping[str, Any],
    policy: Mapping[str, Any] | None = None,
) -> list[str]:
    """Validate a backup manifest against E17-WP18-T01 policy and architectural invariants."""
    issues: list[str] = [f"secret: {s}" for s in find_secrets(manifest)]

    required_fields = (
        "manifest_version",
        "backup_id",
        "environment",
        "created_at_utc",
        "completed_at_utc",
        "source_revision",
        "migration_version",
        "retention_class",
        "backup_role",
        "method",
        "consistency_point",
        "coverage",
        "artifact",
        "encryption",
        "verification",
    )
    missing = [f for f in required_fields if f not in manifest]
    if missing:
        issues.append(f"missing required manifest fields: {missing}")
        return issues

    if manifest["manifest_version"] != MANIFEST_VERSION:
        issues.append(f"manifest_version must be {MANIFEST_VERSION!r}")
    if not isinstance(manifest["backup_id"], str) or not manifest["backup_id"].strip():
        issues.append("backup_id must be a non-empty string")
    if manifest["environment"] not in ALLOWED_ENVIRONMENTS:
        issues.append(f"environment must be one of {list(ALLOWED_ENVIRONMENTS)}")
    if not isinstance(manifest["source_revision"], str) or not manifest["source_revision"].strip():
        issues.append("source_revision must be a non-empty string")
    if not isinstance(manifest["migration_version"], str) or not manifest["migration_version"].strip():
        issues.append("migration_version must be a non-empty string")
    if manifest["retention_class"] != REQUIRED_RETENTION_CLASS:
        issues.append(f"retention_class must be {REQUIRED_RETENTION_CLASS!r}")
    if manifest["backup_role"] != ALLOWED_BACKUP_ROLE:
        issues.append(f"backup_role must be {ALLOWED_BACKUP_ROLE!r}")

    created_dt = None
    completed_dt = None
    try:
        created_dt = parse_utc_timestamp(manifest["created_at_utc"], "created_at_utc")
    except BackupPolicyError as exc:
        issues.append(str(exc))
    try:
        completed_dt = parse_utc_timestamp(manifest["completed_at_utc"], "completed_at_utc")
    except BackupPolicyError as exc:
        issues.append(str(exc))
    if created_dt is not None and completed_dt is not None and completed_dt < created_dt:
        issues.append("completed_at_utc must not be before created_at_utc")

    method = manifest["method"]
    cp = manifest["consistency_point"]
    if not isinstance(cp, Mapping):
        issues.append("consistency_point must be a mapping")
    elif method == "base_backup_with_wal":
        try:
            start_lsn = parse_lsn(cp.get("start_lsn", ""))
            stop_lsn = parse_lsn(cp.get("stop_lsn", ""))
            if stop_lsn < start_lsn:
                issues.append("consistency_point.stop_lsn must not be before start_lsn")
        except BackupPolicyError as exc:
            issues.append(str(exc))
        if not isinstance(cp.get("wal_archive_ref"), str) or not cp["wal_archive_ref"].strip():
            issues.append("consistency_point.wal_archive_ref is required for base_backup_with_wal")
        try:
            parse_utc_timestamp(cp.get("consistent_at_utc", ""), "consistency_point.consistent_at_utc")
        except BackupPolicyError as exc:
            issues.append(str(exc))
    elif method == "logical_dump":
        try:
            parse_utc_timestamp(cp.get("snapshot_at_utc", ""), "consistency_point.snapshot_at_utc")
        except BackupPolicyError as exc:
            issues.append(str(exc))
        try:
            parse_lsn(cp.get("lsn_at_start", ""))
        except BackupPolicyError as exc:
            issues.append(str(exc))
        if not isinstance(cp.get("snapshot_txid"), str) or not cp["snapshot_txid"].strip():
            issues.append("consistency_point.snapshot_txid is required for logical_dump")
    else:
        issues.append("method must be 'base_backup_with_wal' or 'logical_dump'")

    coverage = manifest["coverage"]
    if not isinstance(coverage, Mapping):
        issues.append("coverage must be a mapping")
    else:
        if tuple(coverage.get("schemas") or ()) != THREE_COLLECTIONS:
            issues.append(f"coverage.schemas must be exactly {list(THREE_COLLECTIONS)}")
        tables = coverage.get("tables")
        if not isinstance(tables, list) or not tables:
            issues.append("coverage.tables must be a non-empty list")
        else:
            seen_tables: list[str] = []
            for entry in tables:
                if not isinstance(entry, Mapping):
                    issues.append("coverage.tables entries must be mappings")
                    continue
                schema = entry.get("schema")
                table = entry.get("table")
                if schema not in THREE_COLLECTIONS:
                    issues.append(f"coverage table {schema}.{table} is outside the three collections")
                if not isinstance(entry.get("rows"), int) or isinstance(entry.get("rows"), bool) or entry["rows"] < 0:
                    issues.append(f"coverage table {schema}.{table} rows must be a non-negative integer")
                if not SHA256_RE.fullmatch(str(entry.get("sha256", ""))):
                    issues.append(f"coverage table {schema}.{table} requires valid sha256")
                seen_tables.append(f"{schema}.{table}")
            if set(seen_tables) != set(REQUIRED_TABLES):
                issues.append(f"coverage.tables must cover exactly {list(REQUIRED_TABLES)}")

    artifact = manifest["artifact"]
    if not isinstance(artifact, Mapping):
        issues.append("artifact must be a mapping")
    else:
        for size_key in ("plaintext_bytes", "ciphertext_bytes"):
            val = artifact.get(size_key)
            if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
                issues.append(f"artifact.{size_key} must be a positive integer")
        for hash_key in ("plaintext_sha256", "ciphertext_sha256"):
            if not SHA256_RE.fullmatch(str(artifact.get(hash_key, ""))):
                issues.append(f"artifact.{hash_key} must be a 64-hex sha256 digest")

    enc = manifest["encryption"]
    if not isinstance(enc, Mapping):
        issues.append("encryption must be a mapping")
    else:
        if enc.get("encrypted") is not True:
            issues.append("encryption.encrypted must be true (plaintext fallback forbidden)")
        if enc.get("scheme") not in ALLOWED_AEAD_SCHEMES:
            issues.append(f"encryption.scheme must be one of {list(ALLOWED_AEAD_SCHEMES)}")
        kms = enc.get("kms")
        if not isinstance(kms, Mapping):
            issues.append("encryption.kms reference is required")
        else:
            if not isinstance(kms.get("provider"), str) or not kms["provider"].strip():
                issues.append("encryption.kms.provider is required")
            if not KEY_REF_RE.fullmatch(str(kms.get("key_ref", ""))):
                issues.append("encryption.kms.key_ref must be a kms:// or vault:// reference")
            if not isinstance(kms.get("key_version"), str) or not kms["key_version"].strip():
                issues.append("encryption.kms.key_version is required")
            if "wrapped_key_ref" in kms and kms["wrapped_key_ref"] is not None:
                if not KEY_REF_RE.fullmatch(str(kms["wrapped_key_ref"])):
                    issues.append("encryption.kms.wrapped_key_ref must be a valid kms:// or vault:// reference")
            allowed_kms_keys = {"provider", "key_ref", "key_version", "wrapped_key_ref"}
            extra_kms = set(kms) - allowed_kms_keys
            if extra_kms:
                issues.append(f"unexpected encryption.kms fields: {sorted(extra_kms)}")

    ver = manifest["verification"]
    if not isinstance(ver, Mapping):
        issues.append("verification must be a mapping")
    else:
        if ver.get("test_decrypt_verified") is not True:
            issues.append("verification.test_decrypt_verified must be true")
        if ver.get("status") != "verified":
            issues.append("verification.status must be 'verified'")
        try:
            parse_utc_timestamp(ver.get("verified_at_utc", ""), "verification.verified_at_utc")
        except BackupPolicyError as exc:
            issues.append(str(exc))
        if not SHA256_RE.fullmatch(str(ver.get("aad_sha256", ""))):
            issues.append("verification.aad_sha256 must be a valid 64-hex digest")

    if policy is not None:
        pol_issues = validate_backup_policy(policy)
        issues.extend(f"policy: {p}" for p in pol_issues)

    return issues


def validate_receipt(
    receipt: Mapping[str, Any],
    manifest: Mapping[str, Any],
) -> list[str]:
    """Validate a verification receipt against its manifest and secret rules."""
    issues = [f"secret: {s}" for s in find_secrets(receipt)]
    required = {
        "receipt_version",
        "backup_id",
        "manifest_sha256",
        "verified_at_utc",
        "source_revision",
        "migration_version",
        "retention_class",
        "ciphertext_sha256",
        "decrypt_verified",
        "table_digests_verified",
        "promotable",
        "checks",
    }
    missing = sorted(required - set(receipt))
    if missing:
        return issues + [f"missing receipt fields: {missing}"]
    if receipt["receipt_version"] != RECEIPT_VERSION:
        issues.append(f"receipt_version must be {RECEIPT_VERSION!r}")
    if receipt["backup_id"] != manifest.get("backup_id"):
        issues.append("receipt backup_id does not match manifest")
    expected_m_sha = canonical_sha256(manifest)
    if receipt["manifest_sha256"] != expected_m_sha:
        issues.append("receipt manifest_sha256 does not match canonical manifest digest")
    try:
        parse_utc_timestamp(receipt["verified_at_utc"], "receipt.verified_at_utc")
    except BackupPolicyError as exc:
        issues.append(str(exc))
    if receipt["ciphertext_sha256"] != manifest.get("artifact", {}).get("ciphertext_sha256"):
        issues.append("receipt ciphertext_sha256 does not match manifest")
    if receipt["promotable"] is True:
        if not (receipt["decrypt_verified"] is True and receipt["table_digests_verified"] is True):
            issues.append("promotable receipt requires decrypt_verified and table_digests_verified")
        for chk in receipt.get("checks", []):
            if chk.get("status") != "pass":
                issues.append(f"promotable receipt has failed check: {chk.get('name')}")
    return issues


# ---------------------------------------------------------------------------
# Verification, decryption, and atomic snapshot store
# ---------------------------------------------------------------------------


def verify_and_decrypt_backup(
    manifest: Mapping[str, Any],
    archive_bytes: bytes,
    key_ring: SyntheticKeyRing,
    *,
    verified_at_utc: str | None = None,
    policy: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify manifest, ciphertext digest, AEAD decryption, and per-table digests.

    Blocks retrieval immediately on checksum mismatch before attempting decryption,
    and rejects wrong/missing/revoked keys or AAD tampering fail-closed.
    """
    manifest_issues = validate_backup_manifest(manifest, policy=policy)
    if manifest_issues:
        raise BackupVerificationError(f"Invalid backup manifest: {'; '.join(manifest_issues)}")

    artifact = manifest["artifact"]
    expected_c_bytes = artifact["ciphertext_bytes"]
    expected_c_sha = artifact["ciphertext_sha256"]
    actual_c_sha = sha256_bytes(archive_bytes)
    if len(archive_bytes) != expected_c_bytes or actual_c_sha != expected_c_sha:
        raise BackupVerificationError(
            f"Checksum mismatch blocks retrieval: expected bytes={expected_c_bytes} sha256={expected_c_sha}, "
            f"got bytes={len(archive_bytes)} sha256={actual_c_sha}"
        )

    kms = manifest["encryption"]["kms"]
    key_entry = key_ring.get_for_decrypt(kms["key_ref"], kms["key_version"])
    aad = _build_aad(
        backup_id=manifest["backup_id"],
        environment=manifest["environment"],
        migration_version=manifest["migration_version"],
        retention_class=manifest["retention_class"],
        key_ref=kms["key_ref"],
        key_version=kms["key_version"],
    )
    if sha256_bytes(aad) != manifest["verification"]["aad_sha256"]:
        raise BackupVerificationError("verification.aad_sha256 does not match manifest AAD")

    compressed_plaintext = open_archive_envelope(archive_bytes, key_entry.key_bytes, aad=aad)
    try:
        plaintext_bytes = zlib.decompress(compressed_plaintext)
    except zlib.error as exc:
        raise BackupVerificationError(f"Corrupt compressed backup payload: {exc}") from exc

    if len(plaintext_bytes) != artifact["plaintext_bytes"] or sha256_bytes(plaintext_bytes) != artifact["plaintext_sha256"]:
        raise BackupVerificationError("Decrypted plaintext size or sha256 mismatch")

    payload = json.loads(plaintext_bytes.decode("utf-8"))
    tables_data = payload.get("tables_data") or {}
    expected_tables = {f"{t['schema']}.{t['table']}": t for t in manifest["coverage"]["tables"]}
    if set(tables_data) != set(expected_tables):
        raise BackupVerificationError("Restored table set does not match manifest coverage")

    for full_name, expected_meta in expected_tables.items():
        rows = tables_data[full_name]
        if len(rows) != expected_meta["rows"] or canonical_sha256(rows) != expected_meta["sha256"]:
            raise BackupVerificationError(f"Table digest or row count mismatch for {full_name}")

    ver_ts = verified_at_utc or manifest["verification"]["verified_at_utc"]
    parse_utc_timestamp(ver_ts, "verified_at_utc")

    receipt = {
        "receipt_version": RECEIPT_VERSION,
        "backup_id": manifest["backup_id"],
        "manifest_sha256": canonical_sha256(manifest),
        "verified_at_utc": ver_ts,
        "source_revision": manifest["source_revision"],
        "migration_version": manifest["migration_version"],
        "retention_class": manifest["retention_class"],
        "ciphertext_sha256": actual_c_sha,
        "decrypt_verified": True,
        "table_digests_verified": True,
        "promotable": True,
        "checks": [
            {"name": "manifest_schema", "status": "pass"},
            {"name": "ciphertext_checksum", "status": "pass"},
            {"name": "aead_decrypt", "status": "pass"},
            {"name": "table_digests", "status": "pass"},
            {"name": "secret_scan", "status": "pass"},
        ],
    }
    secret_hits = find_secrets(receipt)
    if secret_hits:
        raise BackupVerificationError(f"Secret detected in verification receipt: {secret_hits}")

    return {
        "payload": payload,
        "receipt": receipt,
    }


def _atomic_write_text(path: Path, text: str) -> None:
    tmp_path = path.with_name(f".{path.name}.tmp.{secrets.token_hex(6)}")
    tmp_path.write_text(text, encoding="utf-8")
    os.replace(tmp_path, path)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    tmp_path = path.with_name(f".{path.name}.tmp.{secrets.token_hex(6)}")
    tmp_path.write_bytes(data)
    os.replace(tmp_path, path)


class BackupStore:
    """Atomic encrypted backup store preserving prior known-good state on failure."""

    def __init__(
        self,
        root_dir: Path,
        *,
        policy_path: Path = DEFAULT_POLICY_PATH,
    ) -> None:
        self.root_dir = Path(root_dir)
        self.staging_dir = self.root_dir / "staging"
        self.snapshots_dir = self.root_dir / "snapshots"
        self.latest_pointer_path = self.root_dir / "latest_known_good.json"
        self.audit_log_path = self.root_dir / "audit_log.jsonl"
        self.policy = load_backup_policy(policy_path)
        issues = validate_backup_policy(self.policy)
        if issues:
            raise BackupPolicyError(f"Invalid backup policy: {'; '.join(issues)}")
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)

    def _append_audit_event(
        self,
        *,
        backup_id: str,
        outcome: str,
        timestamp_utc: str,
        detail: str,
        key_ref: str,
        key_version: str,
    ) -> None:
        event = {
            "timestamp_utc": timestamp_utc,
            "backup_id": backup_id,
            "outcome": outcome,
            "detail": detail,
            "key_ref": key_ref,
            "key_version": key_version,
        }
        secret_hits = find_secrets(event)
        if secret_hits:
            raise BackupPolicyError(f"Audit event rejected due to secret-like content: {secret_hits}")
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, sort_keys=True) + "\n")

    def get_last_retained_manifest(self) -> dict[str, Any] | None:
        """Load the manifest pointed to by ``latest_known_good.json``, if present."""
        if not self.latest_pointer_path.is_file():
            return None
        pointer = json.loads(self.latest_pointer_path.read_text(encoding="utf-8"))
        manifest_rel = pointer["manifest_relpath"]
        manifest_path = self.root_dir / manifest_rel
        return json.loads(manifest_path.read_text(encoding="utf-8"))

    def get_last_retained_archive(self) -> bytes | None:
        """Load the encrypted archive bytes pointed to by ``latest_known_good.json``."""
        if not self.latest_pointer_path.is_file():
            return None
        pointer = json.loads(self.latest_pointer_path.read_text(encoding="utf-8"))
        archive_path = self.root_dir / pointer["archive_relpath"]
        return archive_path.read_bytes()

    def generate_encrypted_backup(
        self,
        target: DisposableDatabaseTarget,
        key_ring: SyntheticKeyRing,
        *,
        backup_id: str,
        environment: str = "local_test",
        backup_role: str = ALLOWED_BACKUP_ROLE,
        method: str = "base_backup_with_wal",
        key_ref: str = "kms://synthetic-kms/uad-backup-primary",
        key_version: str = "v2026-12-07",
        created_at_utc: str | None = None,
        completed_at_utc: str | None = None,
        nonce: bytes | None = None,
        inject_failure: str | None = None,
    ) -> dict[str, Any]:
        """Generate, verify, test-decrypt, and atomically commit an encrypted backup.

        On any failure (including ``inject_failure="interrupted_export"`` or
        ``inject_failure="corrupt_ciphertext"``), staging artifacts are cleaned up
        and any prior known-good snapshot and manifest remain intact.
        """
        created_ts = created_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        completed_ts = completed_at_utc or created_ts
        parse_utc_timestamp(created_ts, "created_at_utc")
        parse_utc_timestamp(completed_ts, "completed_at_utc")

        stage_dir = self.staging_dir / backup_id
        if stage_dir.exists():
            shutil.rmtree(stage_dir)
        stage_dir.mkdir(parents=True, exist_ok=True)

        try:
            if environment not in ALLOWED_ENVIRONMENTS:
                raise BackupPolicyError(f"Unsupported environment: {environment!r}")

            key_entry = key_ring.get_for_encrypt(key_ref, key_version)

            # Simulate writing a partial temporary staging file before interruption.
            partial_path = stage_dir / "backup.tar.gz.enc.part"
            partial_path.write_bytes(b"UADB1-INCOMPLETE-STREAM")

            export = target.export_snapshot(
                role=backup_role,
                method=method,
                consistent_at_utc=created_ts,
                inject_failure=inject_failure,
            )

            plaintext_payload = {
                "backup_id": backup_id,
                "db_name": export["db_name"],
                "server_version": export["server_version"],
                "migration_version": export["migration_version"],
                "source_revision": export["source_revision"],
                "consistency_point": export["consistency_point"],
                "tables_data": export["tables_data"],
            }
            plaintext_bytes = canonical_json_bytes(plaintext_payload)
            compressed = zlib.compress(plaintext_bytes, level=6)

            aad = _build_aad(
                backup_id=backup_id,
                environment=environment,
                migration_version=export["migration_version"],
                retention_class=REQUIRED_RETENTION_CLASS,
                key_ref=key_entry.key_ref,
                key_version=key_entry.key_version,
            )
            archive_bytes = seal_archive_envelope(
                compressed, key_entry.key_bytes, aad=aad, nonce=nonce
            )
            if inject_failure == "corrupt_ciphertext":
                ba = bytearray(archive_bytes)
                ba[-1] ^= 0xFF
                archive_bytes = bytes(ba)

            kms_block: dict[str, Any] = {
                "provider": key_entry.provider,
                "key_ref": key_entry.key_ref,
                "key_version": key_entry.key_version,
            }
            if key_entry.wrapped_key_ref:
                kms_block["wrapped_key_ref"] = key_entry.wrapped_key_ref

            manifest: dict[str, Any] = {
                "manifest_version": MANIFEST_VERSION,
                "backup_id": backup_id,
                "environment": environment,
                "created_at_utc": created_ts,
                "completed_at_utc": completed_ts,
                "source_revision": export["source_revision"],
                "migration_version": export["migration_version"],
                "retention_class": REQUIRED_RETENTION_CLASS,
                "backup_role": backup_role,
                "method": method,
                "consistency_point": export["consistency_point"],
                "coverage": {
                    "schemas": export["schemas"],
                    "tables": export["table_summaries"],
                },
                "artifact": {
                    "format": "canonical-json-zlib-aead",
                    "compression": "zlib",
                    "plaintext_bytes": len(plaintext_bytes),
                    "plaintext_sha256": sha256_bytes(plaintext_bytes),
                    "ciphertext_bytes": len(archive_bytes),
                    "ciphertext_sha256": sha256_bytes(archive_bytes),
                },
                "encryption": {
                    "encrypted": True,
                    "scheme": "chacha20-poly1305",
                    "kms": kms_block,
                },
                "verification": {
                    "test_decrypt_verified": True,
                    "verified_at_utc": completed_ts,
                    "aad_sha256": sha256_bytes(aad),
                    "status": "verified",
                },
            }

            if inject_failure == "checksum_mismatch":
                manifest["artifact"]["ciphertext_sha256"] = "f" * 64

            # Verify and test-decrypt staged bytes before committing.
            verification_result = verify_and_decrypt_backup(
                manifest,
                archive_bytes,
                key_ring,
                verified_at_utc=completed_ts,
                policy=self.policy,
            )
            receipt = verification_result["receipt"]
            receipt_issues = validate_receipt(receipt, manifest)
            if receipt_issues:
                raise BackupVerificationError(f"Final receipt invalid: {receipt_issues}")

            if partial_path.exists():
                partial_path.unlink()

            staged_archive_path = stage_dir / "backup.bin.enc"
            staged_manifest_path = stage_dir / "manifest.json"
            staged_receipt_path = stage_dir / "receipt.json"
            _atomic_write_bytes(staged_archive_path, archive_bytes)
            _atomic_write_text(staged_manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            _atomic_write_text(staged_receipt_path, json.dumps(receipt, indent=2, sort_keys=True) + "\n")

            committed_dir = self.snapshots_dir / backup_id
            if committed_dir.exists():
                raise BackupPolicyError(f"Snapshot {backup_id!r} already exists; in-place overwrite forbidden")
            os.replace(stage_dir, committed_dir)

            pointer = {
                "backup_id": backup_id,
                "committed_at_utc": completed_ts,
                "manifest_relpath": f"snapshots/{backup_id}/manifest.json",
                "archive_relpath": f"snapshots/{backup_id}/backup.bin.enc",
                "receipt_relpath": f"snapshots/{backup_id}/receipt.json",
                "manifest_sha256": canonical_sha256(manifest),
                "ciphertext_sha256": manifest["artifact"]["ciphertext_sha256"],
            }
            _atomic_write_text(
                self.latest_pointer_path,
                json.dumps(pointer, indent=2, sort_keys=True) + "\n",
            )
            self._append_audit_event(
                backup_id=backup_id,
                outcome="committed",
                timestamp_utc=completed_ts,
                detail="encrypted_backup_verified_and_promoted",
                key_ref=key_ref,
                key_version=key_version,
            )
            return {
                "status": "committed",
                "snapshot_dir": committed_dir,
                "manifest": manifest,
                "receipt": receipt,
                "archive_bytes": archive_bytes,
            }
        except Exception as exc:
            if stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)
            self._append_audit_event(
                backup_id=backup_id,
                outcome="failed_preserved_prior",
                timestamp_utc=completed_ts,
                detail=f"{type(exc).__name__}",
                key_ref=key_ref,
                key_version=key_version,
            )
            raise
