#!/usr/bin/env python3
"""Configuration-bound static dashboard manifest, verifier, and disposable server.

Implements UAD-E17-WP12-T01 (#1289), parent UAD-E17-WP12 (#1268), and subtask
UAD-E17-WP12-T01-ST01 (#1312) using Python 3.12+ standard library only (100%
offline, zero live network calls, synthetic fixtures only).

Invariants enforced (all fail closed):
1. Static dashboard manifests bind SHA-256 content hashes and an explicit
   SemVer API compatibility range without bundling tenant data or secrets.
2. Public runtime settings are strictly allowlisted from environment overlays;
   database DSNs, secret references, tenant/device IDs, serial numbers, raw
   payloads, and seeded secret markers are rejected at any depth.
3. Cache headers enforce revalidation/no-store on index HTML and runtime config,
   and immutable long-lived caching on content-hashed assets.
4. Documented preview routes (/preview/<candidate_id>/) serve exact candidate
   assets; wrong-route assets and missing chunks fail closed without HTML
   fallback.
5. Stale cached HTML and incompatible API versions fail closed with an explicit
   fallback decision instead of exposing mixed asset/API combinations.
6. Architectural boundaries preserve separated user_data, hardware_catalog, and
   software_catalog schemas and keep passive discovery separate from compute.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
from typing import Any
from urllib.parse import parse_qsl, urlsplit

DASHBOARD_DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DASHBOARD_DEPLOY_DIR.parents[1]
DEFAULT_ROLLOUT_YAML = DASHBOARD_DEPLOY_DIR / "rollout.yaml"
DEFAULT_IMAGE_MANIFEST = REPO_ROOT / "deploy" / "images" / "image-manifest.json"
DEFAULT_OVERLAYS_DIR = REPO_ROOT / "config" / "overlays"
DEFAULT_API_COMPAT_PATH = (
    REPO_ROOT / "services" / "api" / "versions" / "compat" / "versions_compat.py"
)

WORK_ITEM = "UAD-E17-WP12-T01"
PARENT_WORK_ITEM = "UAD-E17-WP12"
SUBTASK_WORK_ITEM = "UAD-E17-WP12-T01-ST01"
SCHEMA_VERSION = "1.0.0"

REQUIRED_COLLECTIONS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)

EXPECTED_CACHE_POLICIES: dict[str, str] = {
    "index_html": "no-cache, no-store, must-revalidate",
    "runtime_config_json": "no-store, max-age=0",
    "manifest_json": "no-cache, must-revalidate",
    "hashed_assets": "public, max-age=31536000, immutable",
}

ALLOWED_PUBLIC_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "environment",
        "release_id",
        "candidate_id",
        "api_base_url",
        "api_compat_range",
        "feature_flags",
        "passive_discovery_only",
        "compute_opt_in_required",
        "collections_mode",
    }
)

ALLOWED_FEATURE_FLAGS: frozenset[str] = frozenset(
    {
        "passive_inventory_read_only",
        "catalog_browse",
        "compatibility_banner",
    }
)

FORBIDDEN_PRIVATE_KEYS: frozenset[str] = frozenset(
    {
        "accesstoken",
        "apikey",
        "authorization",
        "authtoken",
        "bearer",
        "computeoptindefault",
        "credential",
        "databaseurl",
        "defaulttenantid",
        "deviceid",
        "devices",
        "dsn",
        "email",
        "enrollmentid",
        "hardwareserial",
        "idtoken",
        "macaddress",
        "password",
        "passwd",
        "postgresdsn",
        "privatekey",
        "pwd",
        "rawpayload",
        "rawvalue",
        "refreshtoken",
        "secret",
        "secretkey",
        "secretrefs",
        "serial",
        "serialnumber",
        "sessionid",
        "signingkey",
        "tenantdata",
        "tenantid",
        "tenants",
        "token",
        "udid",
        "unitserial",
        "userid",
    }
)

FORBIDDEN_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "tenant",
        "device_id",
        "serial",
        "serial_number",
        "unit_serial",
        "token",
        "access_token",
        "api_key",
        "secret",
        "email",
        "udid",
    }
)

ALLOWED_DEEP_LINK_PREFIXES: tuple[str, ...] = (
    "/",
    "/inventory",
    "/inventory/devices",
    "/inventory/software",
    "/inventory/observations",
    "/privacy/consents",
    "/privacy/exports",
    "/privacy/deletions",
    "/catalog/hardware",
    "/catalog/software",
)

CANDIDATE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
RANGE_TERM_RE = re.compile(
    r"^(>=|<=|>|<|==|=)?\s*(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"
)
HASHED_ASSET_NAME_RE = re.compile(
    r"^[a-z0-9][a-z0-9_-]*\.([0-9a-f]{12})\.(js|css)$"
)

# Secret & marker patterns scanned on all manifest, config, HTML, and asset bytes.
SECRET_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "live_secret_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "jwt_token",
    ),
    (re.compile(r"secretref://", re.IGNORECASE), "secret_ref_uri"),
    (re.compile(r"postgresql(?:\+tls)?://", re.IGNORECASE), "database_dsn"),
    (
        re.compile(r"(?:SEEDED|INJECTED)[_-]SECRET[_-]MARKER", re.IGNORECASE),
        "seeded_secret_marker",
    ),
    (
        re.compile(r"uad[-_]test[-_]secret[-_]marker", re.IGNORECASE),
        "seeded_secret_marker",
    ),
)

PUBLIC_VALUE_FORBIDDEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b"),
        "uuid_in_public_config",
    ),
    (re.compile(r"\b[^@\s]+@[^@\s]+\.[^@\s]+\b"), "email_in_public_config"),
)


class RolloutManifestError(Exception):
    """Fail-closed error for rollout manifest, bundle, or runtime config checks."""

    def __init__(self, code: str, violations: list[str] | str) -> None:
        self.code = code
        if isinstance(violations, str):
            self.violations = [violations]
        else:
            self.violations = list(violations)
        summary = "; ".join(self.violations) if self.violations else code
        super().__init__(f"{code}: {summary}")


def _sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _short_hash(digest: str) -> str:
    return digest.split(":", 1)[1][:12]


def _normalize_key(key: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


# ---------------------------------------------------------------------------
# Stdlib YAML subset parser (supports rollout.yaml without external PyYAML)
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


def _split_yaml_key_value(content: str) -> tuple[str, str | None]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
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
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = _parse_yaml_scalar(content[:idx].strip())
                rest = content[idx + 1 :].strip()
                return str(key), (rest if rest != "" else None)
    raise RolloutManifestError("invalid_yaml", f"expected mapping key:value, got {content!r}")


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif ch == "," and not in_single and not in_double:
            items.append("".join(buf).strip())
            buf.clear()
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_yaml_scalar(token: str) -> Any:
    if token == "":
        return ""
    if token in ("null", "Null", "NULL", "~"):
        return None
    if token in ("true", "True", "TRUE"):
        return True
    if token in ("false", "False", "FALSE"):
        return False
    if token == "{}":
        return {}
    if token == "[]":
        return []
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in _split_flow_items(inner)]
    if token.startswith('"') and token.endswith('"') and len(token) >= 2:
        try:
            return json.loads(token)
        except json.JSONDecodeError:
            return token[1:-1]
    if token.startswith("'") and token.endswith("'") and len(token) >= 2:
        return token[1:-1].replace("''", "'")
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", token):
        return int(token)
    return token


def parse_yaml_subset(text: str) -> Any:
    """Parse a clean YAML subset (mappings, sequences, flow lists, scalars)."""
    stripped_doc = text.lstrip()
    if stripped_doc.startswith("{") or stripped_doc.startswith("["):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise RolloutManifestError("invalid_yaml", f"invalid JSON-compatible YAML: {exc}") from exc

    tokens: list[tuple[int, str, int]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise RolloutManifestError("invalid_yaml", f"line {lineno}: tab indentation forbidden")
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip(), lineno))

    if not tokens:
        raise RolloutManifestError("invalid_yaml", "empty YAML document")

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        indent, content, _ = tokens[idx]
        if indent < min_indent:
            raise RolloutManifestError("invalid_yaml", f"unexpected indent at {content!r}")
        if content == "-" or content.startswith("- "):
            return parse_sequence(idx, indent)
        return parse_mapping(idx, indent)

    def parse_sequence(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        result: list[Any] = []
        while idx < len(tokens):
            indent, content, lineno = tokens[idx]
            if indent < seq_indent or not (content == "-" or content.startswith("- ")):
                break
            if indent > seq_indent:
                raise RolloutManifestError("invalid_yaml", f"line {lineno}: invalid sequence indent")
            item_rest = content[1:].strip() if len(content) > 1 else ""
            idx += 1
            if not item_rest:
                if idx < len(tokens) and tokens[idx][0] > seq_indent:
                    nested, idx = parse_block(idx, seq_indent + 1)
                    result.append(nested)
                else:
                    result.append(None)
                continue
            # Inline "- key: value" starts a mapping element.
            if ":" in item_rest and not item_rest.startswith(('"', "'", "[")):
                key, val_part = _split_yaml_key_value(item_rest)
                item_dict: dict[str, Any] = {}
                if val_part is not None:
                    item_dict[key] = _parse_yaml_scalar(val_part)
                elif idx < len(tokens) and tokens[idx][0] > seq_indent + 1:
                    nested_val, idx = parse_block(idx, seq_indent + 2)
                    item_dict[key] = nested_val
                else:
                    item_dict[key] = None
                if idx < len(tokens) and tokens[idx][0] == seq_indent + 2 and not tokens[idx][1].startswith("-"):
                    extra_map, idx = parse_mapping(idx, seq_indent + 2)
                    item_dict.update(extra_map)
                result.append(item_dict)
            else:
                result.append(_parse_yaml_scalar(item_rest))
        return result, idx

    def parse_mapping(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while idx < len(tokens):
            indent, content, lineno = tokens[idx]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise RolloutManifestError("invalid_yaml", f"line {lineno}: unexpected indentation")
            if content == "-" or content.startswith("- "):
                break
            key, val_part = _split_yaml_key_value(content)
            idx += 1
            if val_part is not None:
                result[key] = _parse_yaml_scalar(val_part)
            elif idx < len(tokens) and tokens[idx][0] > map_indent:
                nested, idx = parse_block(idx, map_indent + 1)
                result[key] = nested
            elif idx < len(tokens) and tokens[idx][0] == map_indent and (
                tokens[idx][1] == "-" or tokens[idx][1].startswith("- ")
            ):
                # Allow 0-indented sequence directly under a key (YAML standard style).
                nested_seq, idx = parse_sequence(idx, map_indent)
                result[key] = nested_seq
            else:
                result[key] = None
        return result, idx

    parsed, next_idx = parse_block(0, tokens[0][0])
    if next_idx != len(tokens):
        raise RolloutManifestError("invalid_yaml", f"trailing YAML content at line {tokens[next_idx][2]}")
    return parsed


# ---------------------------------------------------------------------------
# SemVer parsing & API compatibility evaluation
# ---------------------------------------------------------------------------


def parse_semver(version: object) -> tuple[int, int, int]:
    """Parse strict MAJOR.MINOR.PATCH version; fail closed on invalid tokens."""
    if not isinstance(version, str):
        raise RolloutManifestError("invalid_api_version", f"API version must be string, got {version!r}")
    m = SEMVER_RE.fullmatch(version.strip())
    if not m:
        raise RolloutManifestError("invalid_api_version", f"malformed SemVer version: {version!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def parse_compat_range(compat_range: object) -> list[tuple[str, tuple[int, int, int]]]:
    """Parse space-separated SemVer comparators (e.g. '>=1.0.0 <1.2.0')."""
    if not isinstance(compat_range, str) or not compat_range.strip():
        raise RolloutManifestError("invalid_compat_range", "api_compat_range must be a non-empty string")
    terms: list[tuple[str, tuple[int, int, int]]] = []
    for raw_term in compat_range.strip().split():
        m = RANGE_TERM_RE.fullmatch(raw_term)
        if not m:
            raise RolloutManifestError(
                "invalid_compat_range",
                f"unsupported comparator {raw_term!r} in {compat_range!r}",
            )
        op = m.group(1) or "=="
        if op == "=":
            op = "=="
        ver = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
        terms.append((op, ver))
    if not terms:
        raise RolloutManifestError("invalid_compat_range", "empty api_compat_range")
    return terms


def evaluate_api_compatibility(api_version: object, compat_range: str) -> dict[str, Any]:
    """Check whether active API version satisfies compat_range; return fallback on mismatch."""
    try:
        parsed_ver = parse_semver(api_version)
    except RolloutManifestError as exc:
        return {
            "compatible": False,
            "status": "incompatible_api_version",
            "api_version": api_version,
            "api_compat_range": compat_range,
            "reason": exc.code,
            "fallback": {
                "code": "incompatible_api_version",
                "action": "render_incompatible_fallback",
                "http_status": 426,
                "expose_assets": False,
                "reload_required": True,
                "message": f"Invalid or unknown API version {api_version!r}; dashboard boot blocked.",
            },
        }

    terms = parse_compat_range(compat_range)
    ops = {
        ">=": lambda a, b: a >= b,
        "<=": lambda a, b: a <= b,
        ">": lambda a, b: a > b,
        "<": lambda a, b: a < b,
        "==": lambda a, b: a == b,
    }
    matched = all(ops[op](parsed_ver, target) for op, target in terms)
    if matched:
        return {
            "compatible": True,
            "status": "ok",
            "api_version": api_version,
            "api_compat_range": compat_range,
            "reason": None,
            "fallback": None,
        }
    return {
        "compatible": False,
        "status": "incompatible_api_version",
        "api_version": api_version,
        "api_compat_range": compat_range,
        "reason": "api_version_out_of_range",
        "fallback": {
            "code": "incompatible_api_version",
            "action": "render_incompatible_fallback",
            "http_status": 426,
            "expose_assets": False,
            "reload_required": True,
            "message": (
                f"Active API version {api_version} does not satisfy {compat_range}; "
                "reload compatible dashboard bundle."
            ),
        },
    }


# ---------------------------------------------------------------------------
# Secret, private-key, and public-config scanning
# ---------------------------------------------------------------------------


def scan_for_secrets_and_private_data(
    payload: Any = None,
    *,
    raw_text: str | None = None,
    where: str = "artifact",
    check_public_values: bool = False,
) -> list[str]:
    """Return violation strings for forbidden private keys, secret markers, or private values."""
    violations: list[str] = []

    def _walk(value: Any, path: str) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                norm = _normalize_key(key)
                if norm in FORBIDDEN_PRIVATE_KEYS:
                    violations.append(f"forbidden_private_key:{where}:{path}.{key}")
                _walk(item, f"{path}.{key}")
        elif isinstance(value, list):
            for idx, item in enumerate(value):
                _walk(item, f"{path}[{idx}]")
        elif check_public_values and isinstance(value, str):
            for rx, label in PUBLIC_VALUE_FORBIDDEN_PATTERNS:
                if rx.search(value):
                    violations.append(f"{label}:{where}:{path}")
            for rx, label in SECRET_TEXT_PATTERNS:
                if rx.search(value):
                    violations.append(f"seeded_secret_marker_detected:{label}:{where}:{path}")

    if payload is not None:
        _walk(payload, "$")

    if raw_text is not None:
        for rx, label in SECRET_TEXT_PATTERNS:
            if rx.search(raw_text):
                violations.append(f"seeded_secret_marker_detected:{label}:{where}")
        if check_public_values:
            for rx, label in PUBLIC_VALUE_FORBIDDEN_PATTERNS:
                if rx.search(raw_text):
                    violations.append(f"{label}:{where}")

    return sorted(set(violations))


def validate_public_runtime_config(config: dict[str, Any]) -> None:
    """Ensure runtime-config.json exposes only allowlisted public settings."""
    if not isinstance(config, dict):
        raise RolloutManifestError("invalid_runtime_config", "runtime config must be a JSON object")

    violations = scan_for_secrets_and_private_data(
        config,
        raw_text=json.dumps(config, sort_keys=True),
        where="runtime-config.json",
        check_public_values=True,
    )

    extra_keys = sorted(set(config) - ALLOWED_PUBLIC_CONFIG_KEYS)
    if extra_keys:
        violations.append(f"non_public_config_key:{extra_keys}")

    missing_keys = sorted(ALLOWED_PUBLIC_CONFIG_KEYS - set(config))
    if missing_keys:
        violations.append(f"missing_public_config_key:{missing_keys}")

    if config.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_must_be_true")
    if config.get("compute_opt_in_required") is not True:
        violations.append("compute_opt_in_required_must_be_true")

    collections = config.get("collections_mode")
    expected_collections = {
        "user_data_schema": "user_data",
        "hardware_catalog_schema": "hardware_catalog",
        "software_catalog_schema": "software_catalog",
    }
    if collections != expected_collections:
        violations.append(f"invalid_collections_mode:{collections!r}")

    flags = config.get("feature_flags")
    if not isinstance(flags, dict) or set(flags) - ALLOWED_FEATURE_FLAGS:
        violations.append(f"invalid_feature_flags:{flags!r}")
    elif any(not isinstance(v, bool) for v in flags.values()):
        violations.append("feature_flags_must_be_boolean")

    compat = config.get("api_compat_range")
    try:
        parse_compat_range(compat)
    except RolloutManifestError as exc:
        violations.append(str(exc))

    if violations:
        code = "seeded_secret_marker_detected" if any(
            "seeded_secret_marker_detected" in v for v in violations
        ) else "invalid_public_runtime_config"
        raise RolloutManifestError(code, violations)


def build_public_runtime_config(
    *,
    overlay: dict[str, Any],
    release_id: str,
    candidate_id: str,
    api_compat_range: str,
    feature_flags: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Project only public dashboard settings from an environment overlay."""
    if not CANDIDATE_ID_RE.fullmatch(candidate_id):
        raise RolloutManifestError("invalid_candidate_id", f"bad candidate_id: {candidate_id!r}")
    if overlay.get("tenant_defaults", {}).get("passive_discovery_only") is not True:
        raise RolloutManifestError("passive_discovery_required", "overlay must keep passive_discovery_only=true")
    if overlay.get("tenant_defaults", {}).get("compute_opt_in_default") is not False:
        raise RolloutManifestError("compute_opt_in_required", "overlay must keep compute_opt_in_default=false")

    parse_compat_range(api_compat_range)

    config: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "environment": overlay["environment"],
        "release_id": release_id,
        "candidate_id": candidate_id,
        "api_base_url": overlay["endpoints"]["api_url"],
        "api_compat_range": api_compat_range,
        "feature_flags": dict(
            feature_flags
            or {
                "passive_inventory_read_only": True,
                "catalog_browse": True,
                "compatibility_banner": True,
            }
        ),
        "passive_discovery_only": True,
        "compute_opt_in_required": True,
        "collections_mode": dict(overlay["collections"]),
    }
    validate_public_runtime_config(config)
    return config


# ---------------------------------------------------------------------------
# Deterministic synthetic release builder & manifest verifier
# ---------------------------------------------------------------------------


def _render_asset_sources(
    *,
    release_id: str,
    candidate_id: str,
    version: str,
    api_compat_range: str,
) -> dict[str, tuple[bytes, str]]:
    app_js = (
        f"// UAD static dashboard app chunk ({release_id}, candidate={candidate_id}, version={version})\n"
        f"export const UAD_RELEASE = {json.dumps(release_id)};\n"
        f"export const UAD_CANDIDATE = {json.dumps(candidate_id)};\n"
        f"export const UAD_VERSION = {json.dumps(version)};\n"
        f"export const UAD_API_COMPAT_RANGE = {json.dumps(api_compat_range)};\n"
        "export const UAD_PASSIVE_ONLY = true;\n"
        "export function evaluateBootCompatibility(apiVersion, rangeSpec) {\n"
        "  return { release: UAD_RELEASE, apiVersion, rangeSpec, passiveOnly: true };\n"
        "}\n"
    ).encode("utf-8")

    vendor_js = (
        f"// UAD static dashboard vendor chunk ({release_id}, candidate={candidate_id})\n"
        "export const UAD_VENDOR_RUNTIME = 'stdlib-synthetic-shell-1.0';\n"
    ).encode("utf-8")

    styles_css = (
        f"/* UAD static dashboard styles ({release_id}, candidate={candidate_id}) */\n"
        ":root { --uad-surface: #ffffff; --uad-ink: #0f172a; }\n"
        ".uad-fallback-banner { border: 1px solid #b91c1c; padding: 12px; }\n"
    ).encode("utf-8")

    return {
        "app.js": (app_js, "application/javascript; charset=utf-8"),
        "vendor.js": (vendor_js, "application/javascript; charset=utf-8"),
        "styles.css": (styles_css, "text/css; charset=utf-8"),
    }


def _render_index_html(
    *,
    release_id: str,
    candidate_id: str,
    version: str,
    api_compat_range: str,
    config_sha256: str,
    asset_entries: dict[str, dict[str, Any]],
    asset_prefix: str = "",
) -> bytes:
    prefix = asset_prefix.rstrip("/")
    app_path = prefix + asset_entries["app.js"]["path"]
    vendor_path = prefix + asset_entries["vendor.js"]["path"]
    css_path = prefix + asset_entries["styles.css"]["path"]

    lines = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '  <meta charset="utf-8">',
        f'  <meta name="uad-release" content="{release_id}">',
        f'  <meta name="uad-candidate" content="{candidate_id}">',
        f'  <meta name="uad-version" content="{version}">',
        f'  <meta name="uad-api-compat" content="{api_compat_range}">',
        f'  <meta name="uad-config-sha256" content="{config_sha256}">',
        f"  <title>Universal Asset Discovery ({release_id})</title>",
        f'  <link rel="stylesheet" href="{css_path}" data-sha256="{asset_entries["styles.css"]["sha256"]}">',
        "</head>",
        "<body>",
        '  <main id="uad-app" data-passive-only="true"></main>',
        f'  <script type="module" src="{vendor_path}" data-sha256="{asset_entries["vendor.js"]["sha256"]}"></script>',
        f'  <script type="module" src="{app_path}" data-sha256="{asset_entries["app.js"]["sha256"]}"></script>',
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def build_synthetic_release_bundle(
    *,
    release_id: str,
    candidate_id: str,
    version: str,
    api_compat_range: str,
    overlay: dict[str, Any],
    out_dir: Path,
    feature_flags: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """Build a deterministic content-addressed static dashboard release bundle."""
    runtime_config = build_public_runtime_config(
        overlay=overlay,
        release_id=release_id,
        candidate_id=candidate_id,
        api_compat_range=api_compat_range,
        feature_flags=feature_flags,
    )
    config_bytes = (json.dumps(runtime_config, indent=2, sort_keys=True) + "\n").encode("utf-8")
    config_sha256 = _sha256_digest(config_bytes)

    out_dir.mkdir(parents=True, exist_ok=True)
    assets_dir = out_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "runtime-config.json").write_bytes(config_bytes)

    raw_assets = _render_asset_sources(
        release_id=release_id,
        candidate_id=candidate_id,
        version=version,
        api_compat_range=api_compat_range,
    )

    asset_entries: dict[str, dict[str, Any]] = {}
    for logical_name, (content, content_type) in raw_assets.items():
        stem, ext = logical_name.rsplit(".", 1)
        digest = _sha256_digest(content)
        short = _short_hash(digest)
        filename = f"{stem}.{short}.{ext}"
        rel_url_path = f"/assets/{filename}"
        (assets_dir / filename).write_bytes(content)
        asset_entries[logical_name] = {
            "path": rel_url_path,
            "sha256": digest,
            "bytes": len(content),
            "content_type": content_type,
            "immutable": True,
            "route_scope": f"/preview/{candidate_id}/",
        }

    index_bytes = _render_index_html(
        release_id=release_id,
        candidate_id=candidate_id,
        version=version,
        api_compat_range=api_compat_range,
        config_sha256=config_sha256,
        asset_entries=asset_entries,
    )
    index_sha256 = _sha256_digest(index_bytes)
    (out_dir / "index.html").write_bytes(index_bytes)

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "work_item": WORK_ITEM,
        "release_id": release_id,
        "candidate_id": candidate_id,
        "version": version,
        "environment": overlay["environment"],
        "api_compat_range": api_compat_range,
        "config_sha256": config_sha256,
        "index_sha256": index_sha256,
        "preview_route": f"/preview/{candidate_id}/",
        "passive_discovery_only": True,
        "compute_opt_in_required": True,
        "assets": asset_entries,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_sha256 = _sha256_digest(manifest_bytes)
    (out_dir / "asset-manifest.json").write_bytes(manifest_bytes)

    return {
        "release_id": release_id,
        "candidate_id": candidate_id,
        "version": version,
        "environment": overlay["environment"],
        "api_compat_range": api_compat_range,
        "config_sha256": config_sha256,
        "index_sha256": index_sha256,
        "manifest_sha256": manifest_sha256,
        "bundle_dir": str(out_dir),
        "manifest": manifest,
    }


def _validate_asset_route_and_filename(
    logical_name: str,
    asset_meta: dict[str, Any],
    candidate_id: str,
    violations: list[str],
) -> None:
    asset_path = asset_meta.get("path")
    sha = asset_meta.get("sha256")
    route_scope = asset_meta.get("route_scope")
    expected_scope = f"/preview/{candidate_id}/"

    if not isinstance(asset_path, str) or ".." in asset_path.split("/"):
        violations.append(f"wrong_route_asset:{logical_name}:invalid_path:{asset_path!r}")
        return

    if not isinstance(sha, str) or not SHA256_DIGEST_RE.fullmatch(sha):
        violations.append(f"invalid_asset_digest:{logical_name}:{sha!r}")
        return

    if route_scope != expected_scope:
        violations.append(
            f"wrong_route_asset:{logical_name}:route_scope {route_scope!r} != {expected_scope!r}"
        )

    if asset_path.startswith("/preview/"):
        parts = asset_path.strip("/").split("/")
        if len(parts) != 4 or parts[1] != candidate_id or parts[2] != "assets":
            violations.append(
                f"wrong_route_asset:{logical_name}:cross_candidate_path:{asset_path}"
            )
            return
        filename = parts[3]
    elif asset_path.startswith("/assets/") and asset_path.count("/") == 2:
        filename = asset_path.split("/", 2)[2]
    else:
        violations.append(f"wrong_route_asset:{logical_name}:unexpected_prefix:{asset_path}")
        return

    m = HASHED_ASSET_NAME_RE.fullmatch(filename)
    if not m:
        violations.append(f"unhashed_asset_filename:{logical_name}:{filename}")
        return
    if m.group(1) != _short_hash(sha):
        violations.append(
            f"filename_hash_mismatch:{logical_name}:{m.group(1)}!={_short_hash(sha)}"
        )


def verify_release_bundle(
    bundle_dir: Path,
    *,
    expected_release_spec: dict[str, Any] | None = None,
    active_api_version: str | None = None,
    fail_on_incompatible_api: bool = False,
) -> dict[str, Any]:
    """Verify a static dashboard bundle on disk for hashes, routes, public config, and secrets."""
    violations: list[str] = []
    manifest_path = bundle_dir / "asset-manifest.json"
    config_path = bundle_dir / "runtime-config.json"
    index_path = bundle_dir / "index.html"

    for req_path, code in (
        (manifest_path, "missing_manifest"),
        (config_path, "missing_runtime_config"),
        (index_path, "missing_index_html"),
    ):
        if not req_path.is_file():
            raise RolloutManifestError(code, f"missing required bundle file: {req_path}")

    manifest_raw = manifest_path.read_text(encoding="utf-8")
    config_raw = config_path.read_text(encoding="utf-8")
    index_raw = index_path.read_text(encoding="utf-8")

    violations.extend(scan_for_secrets_and_private_data(raw_text=manifest_raw, where="asset-manifest.json"))
    violations.extend(scan_for_secrets_and_private_data(raw_text=config_raw, where="runtime-config.json"))
    violations.extend(scan_for_secrets_and_private_data(raw_text=index_raw, where="index.html"))

    manifest = json.loads(manifest_raw)
    runtime_config = json.loads(config_raw)

    try:
        validate_public_runtime_config(runtime_config)
    except RolloutManifestError as exc:
        violations.extend(exc.violations)

    candidate_id = str(manifest.get("candidate_id", ""))
    release_id = str(manifest.get("release_id", ""))
    if not CANDIDATE_ID_RE.fullmatch(candidate_id):
        violations.append(f"invalid_candidate_id:{candidate_id!r}")
    if runtime_config.get("candidate_id") != candidate_id:
        violations.append("candidate_id_mismatch_between_manifest_and_config")
    if runtime_config.get("release_id") != release_id:
        violations.append("release_id_mismatch_between_manifest_and_config")
    if runtime_config.get("api_compat_range") != manifest.get("api_compat_range"):
        violations.append("api_compat_range_mismatch_between_manifest_and_config")

    actual_config_sha = _sha256_digest(config_raw.encode("utf-8"))
    if actual_config_sha != manifest.get("config_sha256"):
        violations.append(
            f"content_hash_mismatch:runtime-config.json:{actual_config_sha}!={manifest.get('config_sha256')}"
        )

    actual_index_sha = _sha256_digest(index_raw.encode("utf-8"))
    if actual_index_sha != manifest.get("index_sha256"):
        violations.append(
            f"content_hash_mismatch:index.html:{actual_index_sha}!={manifest.get('index_sha256')}"
        )

    assets = manifest.get("assets") or {}
    if not isinstance(assets, dict) or not assets:
        violations.append("missing_assets_map")
    else:
        referenced_paths: set[str] = set()
        for logical_name, meta in assets.items():
            if not isinstance(meta, dict):
                violations.append(f"invalid_asset_entry:{logical_name}")
                continue
            _validate_asset_route_and_filename(logical_name, meta, candidate_id, violations)
            if isinstance(meta.get("path"), str):
                referenced_paths.add(meta["path"])
            asset_rel = str(meta.get("path", "")).lstrip("/")
            if ".." in Path(asset_rel).parts:
                violations.append(f"wrong_route_asset:{logical_name}:path_traversal")
                continue
            # Resolve relative to bundle_dir (strip /preview/<candidate_id>/ if present).
            if asset_rel.startswith(f"preview/{candidate_id}/"):
                disk_rel = asset_rel[len(f"preview/{candidate_id}/") :]
            else:
                disk_rel = asset_rel
            disk_path = bundle_dir / disk_rel
            if not disk_path.is_file():
                violations.append(f"missing_chunk:{meta.get('path')}")
                continue
            chunk_bytes = disk_path.read_bytes()
            chunk_sha = _sha256_digest(chunk_bytes)
            if chunk_sha != meta.get("sha256"):
                violations.append(
                    f"content_hash_mismatch:{meta.get('path')}:{chunk_sha}!={meta.get('sha256')}"
                )
            chunk_text = chunk_bytes.decode("utf-8", errors="ignore")
            violations.extend(
                scan_for_secrets_and_private_data(raw_text=chunk_text, where=str(meta.get("path")))
            )
            referenced_paths.add(str(meta.get("path")))

        # Verify index.html references only declared candidate asset paths (no wrong-route scripts/links).
        html_refs = re.findall(r'(?:src|href)="([^"]+)"', index_raw)
        for ref in html_refs:
            if ref not in referenced_paths:
                violations.append(f"wrong_route_asset:index_html_reference:{ref}")
        for expected_ref in sorted(referenced_paths):
            if expected_ref not in html_refs:
                violations.append(f"missing_asset_reference_in_index:{expected_ref}")

    if expected_release_spec is not None:
        for field in ("release_id", "candidate_id", "version", "api_compat_range", "config_sha256", "index_sha256"):
            if manifest.get(field) != expected_release_spec.get(field):
                violations.append(
                    f"rollout_spec_mismatch:{field}:{manifest.get(field)!r}!={expected_release_spec.get(field)!r}"
                )
        manifest_sha = _sha256_digest(manifest_raw.encode("utf-8"))
        if expected_release_spec.get("manifest_sha256") and manifest_sha != expected_release_spec["manifest_sha256"]:
            violations.append(
                f"content_hash_mismatch:asset-manifest.json:{manifest_sha}!={expected_release_spec['manifest_sha256']}"
            )

    if violations:
        priority = (
            "seeded_secret_marker_detected",
            "wrong_route_asset",
            "missing_chunk",
            "content_hash_mismatch",
            "forbidden_private_key",
        )
        primary = next((p for p in priority if any(p in v for v in violations)), "bundle_verification_failed")
        raise RolloutManifestError(primary, sorted(set(violations)))

    compat_result = None
    if active_api_version is not None:
        compat_result = evaluate_api_compatibility(active_api_version, manifest["api_compat_range"])
        if fail_on_incompatible_api and not compat_result["compatible"]:
            raise RolloutManifestError(
                "incompatible_api_version",
                compat_result["fallback"]["message"],
            )

    return {
        "status": "verified",
        "release_id": release_id,
        "candidate_id": candidate_id,
        "config_sha256": actual_config_sha,
        "index_sha256": actual_index_sha,
        "manifest_sha256": _sha256_digest(manifest_raw.encode("utf-8")),
        "asset_count": len(assets),
        "api_compatibility": compat_result,
    }


def validate_stale_index_against_active(
    stale_index_meta: dict[str, Any],
    active_manifest: dict[str, Any],
    *,
    active_api_version: str,
) -> dict[str, Any]:
    """Verify whether cached HTML metadata matches the active release and API version."""
    reasons: list[str] = []
    stale_release = stale_index_meta.get("release_id")
    active_release = active_manifest.get("release_id")
    if stale_release != active_release:
        reasons.append(f"release_mismatch:{stale_release!r}!={active_release!r}")

    if stale_index_meta.get("config_sha256") != active_manifest.get("config_sha256"):
        reasons.append("config_sha256_mismatch")

    if stale_index_meta.get("index_sha256") != active_manifest.get("index_sha256"):
        reasons.append("index_sha256_mismatch")

    stale_assets = stale_index_meta.get("assets")
    active_asset_paths = {
        meta["path"]: meta["sha256"]
        for meta in (active_manifest.get("assets") or {}).values()
    }
    if isinstance(stale_assets, dict):
        for path, digest in stale_assets.items():
            if active_asset_paths.get(path) != digest:
                reasons.append(f"stale_asset_mismatch:{path}")

    stale_compat = evaluate_api_compatibility(
        active_api_version,
        str(stale_index_meta.get("api_compat_range", "")),
    )
    active_compat = evaluate_api_compatibility(
        active_api_version,
        str(active_manifest.get("api_compat_range", "")),
    )
    if not stale_compat["compatible"]:
        reasons.append(f"stale_index_incompatible_api:{active_api_version}")
    if not active_compat["compatible"]:
        reasons.append(f"active_release_incompatible_api:{active_api_version}")

    if reasons:
        is_stale = any(
            r.startswith(("release_mismatch", "config_sha256", "index_sha256", "stale_asset"))
            for r in reasons
        )
        code = "stale_index_mismatch" if is_stale else "incompatible_api_version"
        return {
            "allowed": False,
            "status": "fallback",
            "reason": code,
            "reasons": reasons,
            "expose_assets": False,
            "reload_required": True,
            "http_status": 409 if is_stale else 426,
            "active_release_id": active_release,
            "observed_index_release_id": stale_release,
            "active_api_version": active_api_version,
        }

    return {
        "allowed": True,
        "status": "ok",
        "reason": None,
        "reasons": [],
        "expose_assets": True,
        "reload_required": False,
        "http_status": 200,
        "active_release_id": active_release,
        "observed_index_release_id": stale_release,
        "active_api_version": active_api_version,
    }


def _load_overlay(overlays_dir: Path, env_name: str) -> dict[str, Any]:
    path = overlays_dir / f"{env_name}.json"
    if not path.is_file():
        raise RolloutManifestError("missing_overlay", f"missing environment overlay: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def verify_rollout_manifest(
    rollout_path: Path = DEFAULT_ROLLOUT_YAML,
    *,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Validate deploy/dashboard/rollout.yaml against overlays, images, API compat, and bundles."""
    if not rollout_path.is_file():
        raise RolloutManifestError("missing_rollout_manifest", f"missing file: {rollout_path}")

    raw_text = rollout_path.read_text(encoding="utf-8")
    violations = scan_for_secrets_and_private_data(raw_text=raw_text, where=rollout_path.name)
    doc = parse_yaml_subset(raw_text)
    if not isinstance(doc, dict):
        raise RolloutManifestError("invalid_rollout_manifest", "rollout.yaml root must be a mapping")

    violations.extend(scan_for_secrets_and_private_data(payload=doc, where=rollout_path.name))

    if doc.get("schema_version") != SCHEMA_VERSION:
        violations.append(f"unexpected_schema_version:{doc.get('schema_version')!r}")
    if doc.get("kind") != "DashboardStaticRollout":
        violations.append(f"unexpected_kind:{doc.get('kind')!r}")

    meta = doc.get("metadata") or {}
    if meta.get("work_item") != WORK_ITEM or meta.get("parent") != PARENT_WORK_ITEM:
        violations.append("metadata_work_item_mismatch")
    if meta.get("component") != "dashboard":
        violations.append("metadata_component_must_be_dashboard")
    if meta.get("passive_discovery_only") is not True or meta.get("compute_opt_in_required") is not True:
        violations.append("metadata_passive_discovery_guard_missing")

    # Cross-check dashboard runtime OCI image digest against deploy/images/image-manifest.json.
    img_manifest_path = repo_root / "deploy" / "images" / "image-manifest.json"
    if img_manifest_path.is_file():
        img_manifest = json.loads(img_manifest_path.read_text(encoding="utf-8"))
        dash_stages = img_manifest["images"]["dashboard"]["stages"]
        runtime_stage = next(s for s in dash_stages if s["name"] == "runtime")
        expected_image_ref = f"uad-dashboard@{runtime_stage['digest']}"
        if meta.get("image_ref") != expected_image_ref:
            violations.append(f"image_ref_mismatch:{meta.get('image_ref')!r}!={expected_image_ref!r}")

    # Architectural three-collections checks.
    arch = doc.get("architecture_boundaries") or {}
    if list(arch.get("collections") or []) != list(REQUIRED_COLLECTIONS):
        violations.append("three_collections_declaration_mismatch")
    if arch.get("tenant_data_bundled") is not False:
        violations.append("tenant_data_bundled_must_be_false")
    if arch.get("unit_records_confined_to") != "user_data":
        violations.append("unit_records_confined_to_must_be_user_data")
    if arch.get("preserve_source_lineage") is not True or arch.get("explicit_unverified_fields") is not True:
        violations.append("lineage_or_unverified_invariant_missing")

    # Cache policy checks.
    cache = doc.get("cache_policy") or {}
    for key, expected_cc in (
        ("index_html", EXPECTED_CACHE_POLICIES["index_html"]),
        ("runtime_config_json", EXPECTED_CACHE_POLICIES["runtime_config_json"]),
        ("manifest_json", EXPECTED_CACHE_POLICIES["manifest_json"]),
        ("hashed_assets", EXPECTED_CACHE_POLICIES["hashed_assets"]),
    ):
        section = cache.get(key) or {}
        if section.get("cache_control") != expected_cc:
            violations.append(f"cache_policy_mismatch:{key}:{section.get('cache_control')!r}")
    if (cache.get("hashed_assets") or {}).get("require_content_hash_in_filename") is not True:
        violations.append("hashed_assets_must_require_content_hash_in_filename")

    # Preview routing checks.
    preview = doc.get("preview_routing") or {}
    if preview.get("documented_preview_route") != "/preview/{candidate_id}/":
        violations.append("documented_preview_route_mismatch")
    if preview.get("enforce_candidate_asset_prefix") is not True:
        violations.append("enforce_candidate_asset_prefix_must_be_true")
    if preview.get("reject_cross_release_assets") is not True:
        violations.append("reject_cross_release_assets_must_be_true")

    # Environment bindings cross-check against config/overlays/*.json.
    overlays_dir = repo_root / "config" / "overlays"
    env_bindings = doc.get("environments") or {}
    for env_name in ("dev", "staging", "production"):
        binding = env_bindings.get(env_name)
        if not isinstance(binding, dict):
            violations.append(f"missing_environment_binding:{env_name}")
            continue
        overlay = _load_overlay(overlays_dir, env_name)
        if binding.get("api_base_url") != overlay["endpoints"]["api_url"]:
            violations.append(f"overlay_api_url_mismatch:{env_name}")
        if binding.get("dashboard_url") != overlay["endpoints"]["dashboard_url"]:
            violations.append(f"overlay_dashboard_url_mismatch:{env_name}")
        if binding.get("passive_discovery_only") is not True:
            violations.append(f"overlay_passive_discovery_mismatch:{env_name}")
        if binding.get("compute_opt_in_required") is not True:
            violations.append(f"overlay_compute_opt_in_mismatch:{env_name}")

    # Release definitions & deterministic bundle verification.
    releases = doc.get("releases") or {}
    if not isinstance(releases, dict) or not {"release-a", "release-b"} <= set(releases):
        violations.append("missing_fixture_releases_a_and_b")
    else:
        seen_candidates: set[str] = set()
        with tempfile.TemporaryDirectory() as tmp:
            for rel_key, rel_spec in releases.items():
                if not isinstance(rel_spec, dict):
                    violations.append(f"invalid_release_spec:{rel_key}")
                    continue
                cand_id = str(rel_spec.get("candidate_id", ""))
                if cand_id in seen_candidates:
                    violations.append(f"duplicate_candidate_id:{cand_id}")
                seen_candidates.add(cand_id)
                expected_preview = f"/preview/{cand_id}/"
                if rel_spec.get("preview_route") != expected_preview:
                    violations.append(
                        f"wrong_route_asset:{rel_key}:preview_route {rel_spec.get('preview_route')!r} != {expected_preview!r}"
                    )

                env_name = str(rel_spec.get("environment", ""))
                overlay = _load_overlay(overlays_dir, env_name)
                built = build_synthetic_release_bundle(
                    release_id=str(rel_spec.get("release_id", "")),
                    candidate_id=cand_id,
                    version=str(rel_spec.get("version", "")),
                    api_compat_range=str(rel_spec.get("api_compat_range", "")),
                    overlay=overlay,
                    out_dir=Path(tmp) / rel_key,
                    feature_flags=rel_spec.get("feature_flags"),
                )
                try:
                    verify_release_bundle(
                        Path(built["bundle_dir"]),
                        expected_release_spec=rel_spec,
                    )
                except RolloutManifestError as exc:
                    violations.extend(exc.violations)

                # Also verify declared asset entries in rollout.yaml itself.
                declared_assets = rel_spec.get("assets") or {}
                if not isinstance(declared_assets, dict) or set(declared_assets) != set(built["manifest"]["assets"]):
                    violations.append(f"declared_assets_keys_mismatch:{rel_key}")
                else:
                    for name, decl in declared_assets.items():
                        _validate_asset_route_and_filename(name, decl, cand_id, violations)
                        built_asset = built["manifest"]["assets"][name]
                        if decl.get("sha256") != built_asset["sha256"] or decl.get("path") != built_asset["path"]:
                            violations.append(f"declared_asset_hash_mismatch:{rel_key}:{name}")

    if violations:
        priority = (
            "seeded_secret_marker_detected",
            "wrong_route_asset",
            "forbidden_private_key",
        )
        primary = next((p for p in priority if any(p in v for v in violations)), "rollout_validation_failed")
        raise RolloutManifestError(primary, sorted(set(violations)))

    return {
        "status": "verified",
        "work_item": WORK_ITEM,
        "schema_version": SCHEMA_VERSION,
        "active_release": doc.get("active_release"),
        "releases": sorted(releases),
        "environments": sorted(env_bindings),
    }


# ---------------------------------------------------------------------------
# Disposable loopback-only static HTTP server
# ---------------------------------------------------------------------------


@dataclass
class _ServedRelease:
    release_id: str
    candidate_id: str
    bundle_dir: Path
    manifest: dict[str, Any]
    index_sha256: str
    config_sha256: str


def _load_served_release(bundle_dir: Path) -> _ServedRelease:
    verify_release_bundle(bundle_dir)
    manifest = json.loads((bundle_dir / "asset-manifest.json").read_text(encoding="utf-8"))
    return _ServedRelease(
        release_id=manifest["release_id"],
        candidate_id=manifest["candidate_id"],
        bundle_dir=bundle_dir,
        manifest=manifest,
        index_sha256=manifest["index_sha256"],
        config_sha256=manifest["config_sha256"],
    )


def _rewrite_html_for_preview(index_html: str, candidate_id: str) -> str:
    return index_html.replace('"/assets/', f'"/preview/{candidate_id}/assets/')


def _has_forbidden_query_params(query_str: str) -> list[str]:
    found: list[str] = []
    for k, _ in parse_qsl(query_str, keep_blank_values=True):
        if k.lower() in FORBIDDEN_QUERY_PARAMS:
            found.append(k)
    return found


def _is_deep_link_path(rel_path: str) -> bool:
    norm = rel_path.rstrip("/") or "/"
    return norm in ALLOWED_DEEP_LINK_PREFIXES


class DisposableDashboardServer:
    """Loopback-only disposable static server for active & preview releases."""

    def __init__(
        self,
        *,
        active_bundle_dir: Path,
        preview_bundle_dirs: dict[str, Path] | None = None,
        active_api_version: str = "1.1.0",
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise RolloutManifestError("non_loopback_host", f"loopback host required, got {host!r}")
        self.active = _load_served_release(active_bundle_dir)
        self.previews: dict[str, _ServedRelease] = {}
        for cand_id, bdir in (preview_bundle_dirs or {}).items():
            served = _load_served_release(bdir)
            if served.candidate_id != cand_id:
                raise RolloutManifestError(
                    "candidate_route_mismatch",
                    f"preview key {cand_id!r} != bundle candidate_id {served.candidate_id!r}",
                )
            self.previews[cand_id] = served
        self.active_api_version = active_api_version
        self._server = ThreadingHTTPServer((host, port), self._build_handler())
        self.host, self.port = self._server.server_address[:2]
        self.base_url = f"http://{self.host}:{self.port}"
        self._thread: threading.Thread | None = None
        self._handler_cls = self._server.RequestHandlerClass

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Execute an offline HTTP/1.1 request (TCP loopback with socketpair IPC fallback)."""
        try:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=5.0)
            try:
                conn.request(method, path, headers=headers or {})
                resp = conn.getresponse()
                body = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, resp_headers, body
            finally:
                conn.close()
        except PermissionError:
            parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

            def _serve_one() -> None:
                try:
                    self._handler_cls(child_sock, ("127.0.0.1", 0), self._server)
                except OSError:
                    pass
                finally:
                    try:
                        child_sock.close()
                    except OSError:
                        pass

            srv_thread = threading.Thread(target=_serve_one, daemon=True)
            srv_thread.start()
            conn = http.client.HTTPConnection("127.0.0.1", timeout=5.0)
            conn.sock = parent_sock
            try:
                req_headers = {"Connection": "close", **(headers or {})}
                conn.request(method, path, headers=req_headers)
                resp = conn.getresponse()
                body = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, resp_headers, body
            finally:
                conn.close()
                srv_thread.join(timeout=2.0)

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_bytes(
                self,
                status: int,
                body: bytes,
                content_type: str,
                cache_control: str,
                *,
                etag: str | None = None,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", cache_control)
                self.send_header("Vary", "Origin, Accept-Encoding")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                if etag:
                    self.send_header("ETag", f'"{etag}"')
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, status: int, payload: dict[str, Any], cache_control: str = "no-store") -> None:
                body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
                self._send_bytes(status, body, "application/json; charset=utf-8", cache_control)

            def _serve_disk_file_checked(
                self,
                release: _ServedRelease,
                file_path: Path,
                expected_sha256: str,
                content_type: str,
                cache_control: str,
                *,
                logical_label: str,
                is_runtime_config: bool = False,
                transform_text: Any = None,
            ) -> None:
                if not file_path.is_file():
                    self._send_json(404, {"error": "missing_chunk", "path": logical_label})
                    return
                raw = file_path.read_bytes()
                actual_sha = _sha256_digest(raw)
                text = raw.decode("utf-8", errors="ignore")
                secret_hits = scan_for_secrets_and_private_data(
                    raw_text=text,
                    where=logical_label,
                    check_public_values=is_runtime_config,
                )
                if is_runtime_config:
                    try:
                        cfg_obj = json.loads(text)
                        validate_public_runtime_config(cfg_obj)
                    except (ValueError, RolloutManifestError) as exc:
                        secret_hits.append(str(exc))

                if secret_hits:
                    self._send_json(
                        403,
                        {
                            "error": "seeded_secret_marker_detected",
                            "path": logical_label,
                            "violations": secret_hits,
                        },
                    )
                    return

                if actual_sha != expected_sha256:
                    self._send_json(
                        500,
                        {
                            "error": "content_hash_mismatch",
                            "path": logical_label,
                            "expected_sha256": expected_sha256,
                            "actual_sha256": actual_sha,
                        },
                    )
                    return

                out_bytes = transform_text(text).encode("utf-8") if transform_text else raw
                self._send_bytes(
                    200,
                    out_bytes,
                    content_type,
                    cache_control,
                    etag=actual_sha,
                    extra_headers={
                        "X-UAD-Dashboard-Release": release.release_id,
                        "X-UAD-API-Version": parent.active_api_version,
                    },
                )

            def _handle_compat_check(self, release: _ServedRelease, query: str) -> None:
                q_params = dict(parse_qsl(query, keep_blank_values=True))
                idx_release = self.headers.get("X-UAD-Index-Release") or q_params.get(
                    "index_release", release.release_id
                )
                idx_cfg_sha = self.headers.get("X-UAD-Index-Config-Sha256") or q_params.get(
                    "index_config_sha256", release.config_sha256
                )
                idx_sha = self.headers.get("X-UAD-Index-Sha256") or q_params.get(
                    "index_sha256", release.index_sha256
                )
                idx_compat = self.headers.get("X-UAD-Index-Api-Compat") or q_params.get(
                    "index_api_compat", release.manifest["api_compat_range"]
                )
                api_ver = self.headers.get("X-UAD-API-Version") or q_params.get(
                    "api_version", parent.active_api_version
                )
                decision = validate_stale_index_against_active(
                    {
                        "release_id": idx_release,
                        "config_sha256": idx_cfg_sha,
                        "index_sha256": idx_sha,
                        "api_compat_range": idx_compat,
                    },
                    release.manifest,
                    active_api_version=api_ver,
                )
                self._send_json(decision["http_status"], decision)

            def _handle_release_route(
                self,
                release: _ServedRelease,
                rel_path: str,
                query: str,
                *,
                preview_candidate: str | None = None,
            ) -> None:
                bad_params = _has_forbidden_query_params(query)
                if bad_params:
                    self._send_json(
                        400,
                        {"error": "forbidden_private_query_param", "params": bad_params},
                    )
                    return

                if rel_path == "/runtime-config.json":
                    self._serve_disk_file_checked(
                        release,
                        release.bundle_dir / "runtime-config.json",
                        release.config_sha256,
                        "application/json; charset=utf-8",
                        EXPECTED_CACHE_POLICIES["runtime_config_json"],
                        logical_label="runtime-config.json",
                        is_runtime_config=True,
                    )
                    return

                if rel_path == "/asset-manifest.json":
                    manifest_bytes = (release.bundle_dir / "asset-manifest.json").read_bytes()
                    self._serve_disk_file_checked(
                        release,
                        release.bundle_dir / "asset-manifest.json",
                        _sha256_digest(manifest_bytes),
                        "application/json; charset=utf-8",
                        EXPECTED_CACHE_POLICIES["manifest_json"],
                        logical_label="asset-manifest.json",
                    )
                    return

                if rel_path == "/compat-check":
                    self._handle_compat_check(release, query)
                    return

                if rel_path.startswith("/assets/"):
                    asset_by_path = {
                        meta["path"]: meta for meta in release.manifest["assets"].values()
                    }
                    meta = asset_by_path.get(rel_path)
                    if meta is None:
                        # Distinguish wrong-route asset (belongs to another release) vs missing chunk.
                        other_paths = {
                            m["path"]
                            for r in [parent.active, *parent.previews.values()]
                            if r.candidate_id != release.candidate_id
                            for m in r.manifest["assets"].values()
                        }
                        err_code = "wrong_route_asset" if rel_path in other_paths else "missing_chunk"
                        status = 409 if err_code == "wrong_route_asset" else 404
                        self._send_json(
                            status,
                            {
                                "error": err_code,
                                "path": rel_path,
                                "candidate_id": release.candidate_id,
                            },
                        )
                        return
                    disk_file = release.bundle_dir / rel_path.lstrip("/")
                    self._serve_disk_file_checked(
                        release,
                        disk_file,
                        meta["sha256"],
                        meta["content_type"],
                        EXPECTED_CACHE_POLICIES["hashed_assets"],
                        logical_label=rel_path,
                    )
                    return

                if _is_deep_link_path(rel_path):
                    transform = (
                        (lambda html_txt: _rewrite_html_for_preview(html_txt, preview_candidate))
                        if preview_candidate
                        else None
                    )
                    self._serve_disk_file_checked(
                        release,
                        release.bundle_dir / "index.html",
                        release.index_sha256,
                        "text/html; charset=utf-8",
                        EXPECTED_CACHE_POLICIES["index_html"],
                        logical_label="index.html",
                        transform_text=transform,
                    )
                    return

                self._send_json(404, {"error": "unknown_route", "path": rel_path})

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlsplit(self.path)
                raw_path = parsed.path or "/"
                if ".." in raw_path.split("/"):
                    self._send_json(400, {"error": "path_traversal_rejected"})
                    return

                if raw_path == "/healthz":
                    self._send_json(200, {"status": "ok", "active_release": parent.active.release_id})
                    return

                if raw_path == "/preview" or raw_path.startswith("/preview/"):
                    parts = raw_path.strip("/").split("/")
                    if len(parts) < 2 or not CANDIDATE_ID_RE.fullmatch(parts[1]):
                        self._send_json(404, {"error": "invalid_preview_route", "path": raw_path})
                        return
                    cand_id = parts[1]
                    preview_release = parent.previews.get(cand_id)
                    if preview_release is None:
                        self._send_json(404, {"error": "unknown_preview_candidate", "candidate_id": cand_id})
                        return
                    sub_path = "/" + "/".join(parts[2:]) if len(parts) > 2 else "/"
                    self._handle_release_route(
                        preview_release,
                        sub_path,
                        parsed.query,
                        preview_candidate=cand_id,
                    )
                    return

                self._handle_release_route(parent.active, raw_path, parsed.query)

        return Handler

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def __enter__(self) -> DisposableDashboardServer:
        self.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-rollout", help="Validate deploy/dashboard/rollout.yaml")
    p_val.add_argument("--rollout", type=Path, default=DEFAULT_ROLLOUT_YAML)
    p_val.add_argument("--json", action="store_true")

    p_build = sub.add_parser("build-fixtures", help="Build synthetic Release A and B bundles")
    p_build.add_argument("--out-dir", type=Path, required=True)
    p_build.add_argument("--rollout", type=Path, default=DEFAULT_ROLLOUT_YAML)

    p_verify = sub.add_parser("verify-bundle", help="Verify a built static dashboard bundle")
    p_verify.add_argument("--bundle-dir", type=Path, required=True)
    p_verify.add_argument("--api-version", default="1.1.0")
    p_verify.add_argument("--fail-incompatible", action="store_true")

    args = parser.parse_args(argv)

    try:
        if args.command == "validate-rollout":
            report = verify_rollout_manifest(args.rollout)
            if args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print(f"verified {args.rollout} ({', '.join(report['releases'])})")
            return 0

        if args.command == "build-fixtures":
            doc = parse_yaml_subset(args.rollout.read_text(encoding="utf-8"))
            results = {}
            for rel_key, rel_spec in doc["releases"].items():
                overlay = _load_overlay(DEFAULT_OVERLAYS_DIR, rel_spec["environment"])
                results[rel_key] = build_synthetic_release_bundle(
                    release_id=rel_spec["release_id"],
                    candidate_id=rel_spec["candidate_id"],
                    version=rel_spec["version"],
                    api_compat_range=rel_spec["api_compat_range"],
                    overlay=overlay,
                    out_dir=args.out_dir / rel_key,
                    feature_flags=rel_spec.get("feature_flags"),
                )
            print(json.dumps(results, indent=2, sort_keys=True))
            return 0

        if args.command == "verify-bundle":
            report = verify_release_bundle(
                args.bundle_dir,
                active_api_version=args.api_version,
                fail_on_incompatible_api=args.fail_incompatible,
            )
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0
    except RolloutManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
