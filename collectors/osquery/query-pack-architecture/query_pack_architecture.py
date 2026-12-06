"""Signed, allowlisted osquery query pack architecture (UAD-E09-WP05-T01).

Stdlib only (Python 3.12+). A pack is a versioned set of read-only osquery
queries with an explicit review record per query: purpose, fixture, stability,
sensitivity, consent owner, retention purpose and row budget. The module lints
pack structure, platform/table scope, interval and snapshot bounds, and the SQL
itself, then verifies a UAD control-plane HMAC-SHA256 signature over the
canonical pack JSON.

The SQL policy is the one delivered for #651 (``collectors/osquery/
osquery-integration``): it is loaded with importlib under a unique module name
so the full-repository pytest run cannot collide with another local module
named ``osquery_policy``.

Pinned upstream: osquery 5.14.1 ``osquery/config/packs.cpp`` - pack queries
default to ``interval = 3600``, the maximum interval is 604800 seconds,
``snapshot`` defaults to false, ``removed`` and ``denylist`` default to true,
and platform matching is substring-based. This architecture is stricter:
explicit interval/snapshot/removed values, exact platform tokens and UAD
bounds. No upstream source is copied.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

_INTEGRATION_DIR = Path(__file__).resolve().parents[1] / "osquery-integration"


def _load_integration_module(module_name: str, filename: str):
    spec = importlib.util.spec_from_file_location(
        module_name, _INTEGRATION_DIR / filename
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {filename} from {_INTEGRATION_DIR}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


OSQUERY_POLICY = _load_integration_module(
    "uad_query_pack_osquery_policy", "osquery_policy.py"
)
# osquery_adapter imports the canonical name; point it at the same file for the
# duration of the load, then restore whatever was registered before.
_PREVIOUS_POLICY = sys.modules.get("osquery_policy")
sys.modules["osquery_policy"] = OSQUERY_POLICY
try:
    OSQUERY_ADAPTER = _load_integration_module(
        "uad_query_pack_osquery_adapter", "osquery_adapter.py"
    )
finally:
    if _PREVIOUS_POLICY is None:
        del sys.modules["osquery_policy"]
    else:
        sys.modules["osquery_policy"] = _PREVIOUS_POLICY

OSQUERY_PIN = OSQUERY_POLICY.OSQUERY_PIN
PACK_SCHEMA_VERSION = "1.0.0"
SIGNATURE_ALGORITHM = "hmac-sha256"
MIN_PACK_SECRET_BYTES = 32

MAX_QUERIES = 50
MAX_QUERY_LENGTH = 4096
MIN_INTERVAL_SECONDS = 300
MAX_INTERVAL_SECONDS = 86400
MIN_SNAPSHOT_INTERVAL_SECONDS = 600
OSQUERY_MAX_INTERVAL_SECONDS = 604800
OSQUERY_DEFAULT_INTERVAL_SECONDS = 3600
MAX_SNAPSHOT_ROWS = OSQUERY_POLICY.MAX_ROWS

PLATFORM_OS = {
    "darwin": frozenset({"macos"}),
    "linux": frozenset({"linux"}),
    "windows": frozenset({"windows"}),
    "posix": frozenset({"linux", "macos"}),
    "any": OSQUERY_POLICY.KNOWN_RUNTIME_OSES,
}
ALLOWED_PLATFORM_TOKENS = frozenset(PLATFORM_OS)

PACK_REQUIRED_FIELDS = frozenset({"name", "uad", "platform", "queries"})
PACK_OPTIONAL_FIELDS = frozenset({"version", "description", "shard", "discovery"})
PACK_UAD_FIELDS = frozenset({"revision", "description"})
QUERY_REQUIRED_FIELDS = frozenset({"query", "interval", "snapshot", "removed", "uad"})
QUERY_OPTIONAL_FIELDS = frozenset(
    {"platform", "version", "shard", "denylist", "description"}
)
QUERY_UAD_FIELDS = frozenset(
    {
        "purpose",
        "fixture",
        "stability",
        "sensitivity",
        "consent_owner",
        "retention_purpose",
        "row_budget",
    }
)
STABILITY_VALUES = frozenset({"stable", "experimental"})
SENSITIVITY_VALUES = frozenset({"inventory", "identifier", "security"})
CONSENT_OWNERS = frozenset({"none", "tenant", "device-owner"})
RETENTION_PURPOSES = frozenset({"inventory", "audit", "privacy"})

SIGNED_PACK_FIELDS = frozenset({"schema_version", "pack", "signature"})
SIGNATURE_FIELDS = frozenset({"algorithm", "key_id", "value"})
SIGNING_MODES = frozenset(
    {"valid", "tampered", "wrong-key", "untrusted-key", "missing"}
)

PACK_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
QUERY_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*$")
KEY_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
SIGNATURE_VALUE_PATTERN = re.compile(r"^[0-9a-f]{64}$")
SEMVER_PATTERN = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
OSQUERY_VERSION_PATTERN = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?$")

ISSUE_CODES = frozenset(
    {
        "signature_missing",
        "signature_invalid",
        "signature_key_untrusted",
        "signature_algorithm",
        "signature_schema",
        "pack_schema",
        "pack_name",
        "pack_uad",
        "pack_platform",
        "pack_field_unknown",
        "pack_field_missing",
        "pack_shard",
        "discovery_unsupported",
        "query_count",
        "query_schema",
        "query_name",
        "query_length",
        "query_interval",
        "query_snapshot_interval",
        "query_removed_enabled",
        "query_shard_enabled",
        "query_platform",
        "query_platform_scope",
        "query_version",
        "query_denylist",
        "query_uad",
        "query_uad_field",
        "query_stability",
        "query_sensitivity",
        "query_consent_owner",
        "query_retention",
        "query_row_budget",
        "fixture_missing",
        "rejected_query_shape",
        "rejected_restricted_column",
        "not_collected",
        "unsupported_for_os",
        "not_yet_verified",
        "duplicate_pack_name",
    }
)

FIXTURE_FIELDS = frozenset(
    {
        "synthetic",
        "description",
        "osquery",
        "key_id",
        "untrusted_key_id",
        "base_pack",
        "recorded_results",
        "cases",
    }
)
CASE_FIELDS = frozenset({"id", "signing", "patch", "expected"})
EXPECTED_FIELDS = frozenset({"valid", "reason"})


class PackContractError(ValueError):
    """Raised when a pack document or fixture violates its contract."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Issue:
    code: str
    path: str
    detail: str


@dataclass(frozen=True)
class QueryPlan:
    name: str
    table: str
    columns: tuple[str, ...]
    operating_systems: tuple[str, ...]
    interval: int
    snapshot: bool
    stability: str
    sensitivity: str
    consent_owner: str
    retention_purpose: str
    row_budget: int
    fixture: str


@dataclass(frozen=True)
class ValidatedPack:
    name: str
    revision: str
    platform_token: str
    operating_systems: tuple[str, ...]
    queries: tuple[QueryPlan, ...]


@dataclass(frozen=True)
class LintResult:
    issues: tuple[Issue, ...]
    pack: ValidatedPack | None = None

    @property
    def valid(self) -> bool:
        return not self.issues

    @property
    def codes(self) -> frozenset[str]:
        return frozenset(issue.code for issue in self.issues)


def _issue(code: str, path: str, detail: str) -> Issue:
    return Issue(code=code, path=path, detail=detail)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _check_secret(secret: bytes) -> bytes:
    if not isinstance(secret, bytes) or len(secret) < MIN_PACK_SECRET_BYTES:
        raise ValueError(
            f"pack secret must be bytes of at least {MIN_PACK_SECRET_BYTES} bytes"
        )
    return secret


def canonical_pack_bytes(pack: Mapping[str, Any]) -> bytes:
    """Canonical JSON used as the signed payload."""
    return json.dumps(
        pack, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def sign_pack(pack: Mapping[str, Any], secret: bytes, key_id: str) -> dict[str, Any]:
    """Return the UAD signed-pack envelope for a pack body."""
    _check_secret(secret)
    if not isinstance(key_id, str) or not KEY_ID_PATTERN.fullmatch(key_id):
        raise ValueError("key_id must match [a-z0-9][a-z0-9._-]{2,63}")
    value = hmac.new(secret, canonical_pack_bytes(pack), hashlib.sha256).hexdigest()
    return {
        "schema_version": PACK_SCHEMA_VERSION,
        "pack": pack,
        "signature": {
            "algorithm": SIGNATURE_ALGORITHM,
            "key_id": key_id,
            "value": value,
        },
    }


def _platform_os(value: Any, path: str, issues: list[Issue]) -> frozenset[str] | None:
    if not isinstance(value, str) or not value:
        issues.append(
            _issue("query_platform", path, "platform must be a non-empty string")
        )
        return None
    tokens = [token.strip() for token in value.split(",")]
    if any(not token for token in tokens) or len(set(tokens)) != len(tokens):
        issues.append(
            _issue(
                "query_platform", path, "platform tokens must be unique and non-empty"
            )
        )
        return None
    unknown = [token for token in tokens if token not in ALLOWED_PLATFORM_TOKENS]
    if unknown:
        issues.append(
            _issue(
                "query_platform",
                path,
                f"unsupported platform token(s) {unknown}; expected exact tokens from "
                f"{sorted(ALLOWED_PLATFORM_TOKENS)}",
            )
        )
        return None
    result: set[str] = set()
    for token in tokens:
        result.update(PLATFORM_OS[token])
    return frozenset(result)


def _osquery_version(
    value: Any, path: str, issues: list[Issue]
) -> tuple[int, int, int] | None:
    if not isinstance(value, str):
        issues.append(_issue("query_version", path, "version must be a string"))
        return None
    match = OSQUERY_VERSION_PATTERN.fullmatch(value)
    if match is None:
        issues.append(
            _issue("query_version", path, f"invalid osquery version {value!r}")
        )
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def _pinned_version() -> tuple[int, int, int]:
    parts = [int(part) for part in OSQUERY_PIN.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)  # type: ignore[return-value]


def _lint_uad(
    uad: Any, path: str, issues: list[Issue], recorded_fixtures: set[str] | None
) -> dict[str, Any] | None:
    if not isinstance(uad, Mapping):
        issues.append(_issue("query_uad", path, "uad must be an object"))
        return None
    keys = set(uad)
    missing = QUERY_UAD_FIELDS - keys
    if missing:
        issues.append(
            _issue("query_uad_field", path, f"missing uad fields: {sorted(missing)}")
        )
    unknown = keys - QUERY_UAD_FIELDS
    if unknown:
        issues.append(
            _issue("query_uad_field", path, f"unknown uad fields: {sorted(unknown)}")
        )
    if missing or unknown:
        return None
    purpose = uad["purpose"]
    if not _is_str(purpose) or len(purpose) < 10 or "\n" in purpose:
        issues.append(
            _issue(
                "query_uad_field",
                f"{path}.purpose",
                "purpose must be one line of at least 10 characters",
            )
        )
    fixture = uad["fixture"]
    if not _is_str(fixture) or not PACK_NAME_PATTERN.fullmatch(fixture):
        issues.append(
            _issue(
                "query_uad_field", f"{path}.fixture", "fixture must be a kebab-case id"
            )
        )
    elif recorded_fixtures is not None and fixture not in recorded_fixtures:
        issues.append(
            _issue(
                "fixture_missing", f"{path}.fixture", f"no recorded result {fixture!r}"
            )
        )
    if uad["stability"] not in STABILITY_VALUES:
        issues.append(
            _issue("query_stability", f"{path}.stability", "unknown stability")
        )
    if uad["sensitivity"] not in SENSITIVITY_VALUES:
        issues.append(
            _issue("query_sensitivity", f"{path}.sensitivity", "unknown sensitivity")
        )
    if uad["consent_owner"] not in CONSENT_OWNERS:
        issues.append(
            _issue(
                "query_consent_owner", f"{path}.consent_owner", "unknown consent owner"
            )
        )
    if uad["retention_purpose"] not in RETENTION_PURPOSES:
        issues.append(
            _issue(
                "query_retention",
                f"{path}.retention_purpose",
                "unknown retention purpose",
            )
        )
    budget = uad["row_budget"]
    if not _is_int(budget) or not 1 <= budget <= MAX_SNAPSHOT_ROWS:
        issues.append(
            _issue(
                "query_row_budget",
                f"{path}.row_budget",
                f"row_budget must be 1..{MAX_SNAPSHOT_ROWS}",
            )
        )
        return None
    return dict(uad)


def lint_pack(pack: Any, *, recorded_fixtures: set[str] | None = None) -> LintResult:
    """Lint one unsigned osquery pack body against the UAD architecture."""
    issues: list[Issue] = []
    if not isinstance(pack, Mapping):
        return LintResult((_issue("pack_schema", "pack", "pack must be an object"),))
    keys = set(pack)
    missing = PACK_REQUIRED_FIELDS - keys
    unknown = keys - PACK_REQUIRED_FIELDS - PACK_OPTIONAL_FIELDS
    if missing:
        issues.append(
            _issue("pack_field_missing", "pack", f"missing fields: {sorted(missing)}")
        )
    if unknown:
        issues.append(
            _issue("pack_field_unknown", "pack", f"unknown fields: {sorted(unknown)}")
        )
    if missing:
        return LintResult(tuple(issues))

    name = pack["name"]
    if not _is_str(name) or not PACK_NAME_PATTERN.fullmatch(name):
        issues.append(_issue("pack_name", "pack.name", "name must be kebab-case"))
    pack_uad = pack["uad"]
    revision = None
    if not isinstance(pack_uad, Mapping) or set(pack_uad) != PACK_UAD_FIELDS:
        issues.append(
            _issue(
                "pack_uad", "pack.uad", f"uad must be exactly {sorted(PACK_UAD_FIELDS)}"
            )
        )
    else:
        revision = pack_uad["revision"]
        if not isinstance(revision, str) or not SEMVER_PATTERN.fullmatch(revision):
            issues.append(
                _issue("pack_uad", "pack.uad.revision", "revision must be semver")
            )
        if not _is_str(pack_uad["description"]):
            issues.append(
                _issue(
                    "pack_uad", "pack.uad.description", "description must be non-empty"
                )
            )

    platform_token = pack["platform"]
    platform_os = _platform_os(platform_token, "pack.platform", issues)

    if "shard" in pack:
        shard = pack["shard"]
        if not _is_int(shard) or shard != 0:
            issues.append(
                _issue("pack_shard", "pack.shard", "pack-level sharding is not allowed")
            )
    if "discovery" in pack:
        discovery = pack["discovery"]
        if not isinstance(discovery, list) or discovery:
            issues.append(
                _issue(
                    "discovery_unsupported",
                    "pack.discovery",
                    "discovery queries are not supported",
                )
            )
    if "version" in pack:
        required = _osquery_version(pack["version"], "pack.version", issues)
        if required is not None and required > _pinned_version():
            issues.append(
                _issue(
                    "query_version",
                    "pack.version",
                    f"requires osquery above the {OSQUERY_PIN} pin",
                )
            )
    if "description" in pack and not _is_str(pack["description"]):
        issues.append(
            _issue("pack_schema", "pack.description", "description must be non-empty")
        )

    queries = pack["queries"]
    if not isinstance(queries, Mapping) or not queries:
        issues.append(
            _issue("pack_schema", "pack.queries", "queries must be a non-empty object")
        )
        return LintResult(tuple(issues))
    if len(queries) > MAX_QUERIES:
        issues.append(
            _issue("query_count", "pack.queries", f"at most {MAX_QUERIES} queries")
        )

    plans: list[QueryPlan] = []
    for query_name, query in queries.items():
        path = f"queries.{query_name}"
        if not isinstance(query_name, str) or not QUERY_NAME_PATTERN.fullmatch(
            query_name
        ):
            issues.append(
                _issue(
                    "query_name", path, "query name must be snake_case or kebab-case"
                )
            )
            continue
        if not isinstance(query, Mapping):
            issues.append(_issue("query_schema", path, "query must be an object"))
            continue
        query_keys = set(query)
        missing = QUERY_REQUIRED_FIELDS - query_keys
        unknown = query_keys - QUERY_REQUIRED_FIELDS - QUERY_OPTIONAL_FIELDS
        if missing:
            issues.append(
                _issue("query_schema", path, f"missing fields: {sorted(missing)}")
            )
        if unknown:
            issues.append(
                _issue("query_schema", path, f"unknown fields: {sorted(unknown)}")
            )
        if missing:
            continue

        sql = query["query"]
        if not isinstance(sql, str) or not sql.strip():
            issues.append(
                _issue(
                    "query_schema", f"{path}.query", "query must be a non-empty string"
                )
            )
            sql = None
        elif len(sql) > MAX_QUERY_LENGTH:
            issues.append(
                _issue(
                    "query_length",
                    f"{path}.query",
                    f"at most {MAX_QUERY_LENGTH} characters",
                )
            )
            sql = None

        interval = query["interval"]
        if (
            not _is_int(interval)
            or not MIN_INTERVAL_SECONDS <= interval <= MAX_INTERVAL_SECONDS
        ):
            issues.append(
                _issue(
                    "query_interval",
                    f"{path}.interval",
                    f"interval must be {MIN_INTERVAL_SECONDS}..{MAX_INTERVAL_SECONDS} seconds",
                )
            )
        snapshot = query["snapshot"]
        if not isinstance(snapshot, bool):
            issues.append(
                _issue(
                    "query_schema",
                    f"{path}.snapshot",
                    "snapshot must be an explicit boolean",
                )
            )
            snapshot = None
        elif (
            snapshot and _is_int(interval) and interval < MIN_SNAPSHOT_INTERVAL_SECONDS
        ):
            issues.append(
                _issue(
                    "query_snapshot_interval",
                    f"{path}.interval",
                    f"snapshot queries need at least {MIN_SNAPSHOT_INTERVAL_SECONDS} seconds",
                )
            )
        if query["removed"] is not False:
            issues.append(
                _issue(
                    "query_removed_enabled", f"{path}.removed", "removed must be false"
                )
            )
        if "shard" in query:
            shard = query["shard"]
            if not _is_int(shard) or shard != 0:
                issues.append(
                    _issue(
                        "query_shard_enabled",
                        f"{path}.shard",
                        "sharding is not allowed",
                    )
                )
        if "denylist" in query and not isinstance(query["denylist"], bool):
            issues.append(
                _issue(
                    "query_denylist", f"{path}.denylist", "denylist must be a boolean"
                )
            )
        if "description" in query and not _is_str(query["description"]):
            issues.append(
                _issue(
                    "query_schema",
                    f"{path}.description",
                    "description must be non-empty",
                )
            )

        query_platform_os = platform_os
        if "platform" in query:
            query_platform_os = _platform_os(
                query["platform"], f"{path}.platform", issues
            )
        if (
            platform_os is not None
            and query_platform_os is not None
            and not query_platform_os <= platform_os
        ):
            issues.append(
                _issue(
                    "query_platform_scope",
                    f"{path}.platform",
                    "query platform must be a subset of the pack platform",
                )
            )
        if "version" in query:
            required = _osquery_version(query["version"], f"{path}.version", issues)
            if required is not None and required > _pinned_version():
                issues.append(
                    _issue(
                        "query_version",
                        f"{path}.version",
                        f"requires osquery above the {OSQUERY_PIN} pin",
                    )
                )

        uad = _lint_uad(query["uad"], f"{path}.uad", issues, recorded_fixtures)

        if sql is not None and query_platform_os:
            decisions = {
                os_name: OSQUERY_POLICY.evaluate_query(sql, os_name)
                for os_name in sorted(query_platform_os)
            }
            failing = {
                os_name: decision
                for os_name, decision in decisions.items()
                if decision.disposition != OSQUERY_POLICY.ACCEPTED
            }
            if failing:
                os_name, decision = sorted(failing.items())[0]
                code = decision.disposition
                if code == OSQUERY_POLICY.REJECTED_RESTRICTED_COLUMN:
                    issue_code = "rejected_restricted_column"
                elif code == OSQUERY_POLICY.NOT_COLLECTED:
                    issue_code = "not_collected"
                elif code == OSQUERY_POLICY.UNSUPPORTED_FOR_OS:
                    issue_code = "unsupported_for_os"
                elif code == OSQUERY_POLICY.NOT_YET_VERIFIED:
                    issue_code = "not_yet_verified"
                else:
                    issue_code = "rejected_query_shape"
                issues.append(
                    _issue(
                        issue_code,
                        f"{path}.query",
                        f"{os_name}: {decision.detail}",
                    )
                )
            else:
                tables = {decision.table for decision in decisions.values()}
                if len(tables) != 1:
                    issues.append(
                        _issue(
                            "query_platform_scope",
                            f"{path}.query",
                            "table differs across operating systems",
                        )
                    )
                elif uad is not None:
                    plans.append(
                        QueryPlan(
                            name=query_name,
                            table=tables.pop(),
                            columns=next(iter(decisions.values())).columns,
                            operating_systems=tuple(sorted(query_platform_os)),
                            interval=interval,
                            snapshot=snapshot is True,
                            stability=uad["stability"],
                            sensitivity=uad["sensitivity"],
                            consent_owner=uad["consent_owner"],
                            retention_purpose=uad["retention_purpose"],
                            row_budget=uad["row_budget"],
                            fixture=uad["fixture"],
                        )
                    )

    if issues:
        return LintResult(tuple(issues))
    return LintResult(
        (),
        ValidatedPack(
            name=str(name),
            revision=str(revision),
            platform_token=str(platform_token),
            operating_systems=tuple(sorted(platform_os or ())),
            queries=tuple(plans),
        ),
    )


def verify_signed_pack(
    document: Any,
    secret: bytes,
    *,
    trusted_key_ids: frozenset[str] | set[str],
    recorded_fixtures: set[str] | None = None,
) -> LintResult:
    """Verify the UAD signature, then lint the inner pack."""
    _check_secret(secret)
    issues: list[Issue] = []
    if not isinstance(document, Mapping):
        return LintResult(
            (_issue("signature_schema", "document", "signed pack must be an object"),)
        )
    keys = set(document)
    if keys != SIGNED_PACK_FIELDS:
        issues.append(
            _issue(
                "signature_schema",
                "document",
                f"expected exactly {sorted(SIGNED_PACK_FIELDS)}",
            )
        )
        return LintResult(tuple(issues))
    if document["schema_version"] != PACK_SCHEMA_VERSION:
        issues.append(
            _issue("signature_schema", "schema_version", "unsupported schema version")
        )

    pack = document["pack"]
    signature = document["signature"]
    if signature is None:
        issues.append(
            _issue("signature_missing", "signature", "a signed pack is required")
        )
    elif not isinstance(signature, Mapping):
        issues.append(
            _issue(
                "signature_schema", "signature", "signature must be an object or null"
            )
        )
    else:
        signature_keys = set(signature)
        if signature_keys != SIGNATURE_FIELDS:
            issues.append(
                _issue(
                    "signature_schema",
                    "signature",
                    f"expected exactly {sorted(SIGNATURE_FIELDS)}",
                )
            )
        else:
            if signature["algorithm"] != SIGNATURE_ALGORITHM:
                issues.append(
                    _issue(
                        "signature_algorithm",
                        "signature.algorithm",
                        "unsupported algorithm",
                    )
                )
            key_id = signature["key_id"]
            if not isinstance(key_id, str) or key_id not in trusted_key_ids:
                issues.append(
                    _issue(
                        "signature_key_untrusted",
                        "signature.key_id",
                        "key id is not trusted",
                    )
                )
            value = signature["value"]
            if not isinstance(value, str) or not SIGNATURE_VALUE_PATTERN.fullmatch(
                value
            ):
                issues.append(
                    _issue(
                        "signature_invalid",
                        "signature.value",
                        "signature must be 64 lowercase hex characters",
                    )
                )
            elif isinstance(pack, Mapping):
                expected = hmac.new(
                    secret, canonical_pack_bytes(pack), hashlib.sha256
                ).hexdigest()
                if not hmac.compare_digest(value, expected):
                    issues.append(
                        _issue(
                            "signature_invalid",
                            "signature.value",
                            "signature does not match the pack",
                        )
                    )

    pack_result = lint_pack(pack, recorded_fixtures=recorded_fixtures)
    issues.extend(pack_result.issues)
    if issues:
        return LintResult(tuple(issues))
    return LintResult((), pack_result.pack)


def lint_manifest(packs: Sequence[Any]) -> LintResult:
    """Lint a set of packs and reject duplicate pack names."""
    issues: list[Issue] = []
    names: set[str] = set()
    for index, pack in enumerate(packs):
        result = lint_pack(pack)
        issues.extend(result.issues)
        name = pack.get("name") if isinstance(pack, Mapping) else None
        if isinstance(name, str):
            if name in names:
                issues.append(
                    _issue(
                        "duplicate_pack_name",
                        f"packs[{index}].name",
                        f"duplicate pack name {name!r}",
                    )
                )
            names.add(name)
    return LintResult(tuple(issues))


def load_fixture(path: str | Path) -> dict[str, Any]:
    """Read and validate the synthetic pack fixture."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise PackContractError("fixture_io", f"{source}: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PackContractError("fixture_json", f"{source}: {exc}") from exc
    return validate_fixture(document)


def validate_fixture(document: Any) -> dict[str, Any]:
    """Validate the fixture shape used by the contract tests."""
    if not isinstance(document, Mapping):
        raise PackContractError("fixture_schema", "fixture must be an object")
    keys = set(document)
    if keys != FIXTURE_FIELDS:
        raise PackContractError(
            "fixture_schema", f"expected exactly {sorted(FIXTURE_FIELDS)}"
        )
    if document["synthetic"] is not True:
        raise PackContractError("fixture_schema", "fixture must be labeled synthetic")
    osquery = document["osquery"]
    if not isinstance(osquery, Mapping) or set(osquery) != {"pin", "docs"}:
        raise PackContractError(
            "fixture_schema", "osquery must have exactly pin and docs"
        )
    if osquery["pin"] != OSQUERY_PIN:
        raise PackContractError("fixture_pin", f"expected osquery {OSQUERY_PIN}")
    if not isinstance(osquery["docs"], str) or not osquery["docs"].startswith(
        "https://"
    ):
        raise PackContractError("fixture_schema", "osquery.docs must be an https URL")
    if not isinstance(document["key_id"], str) or not KEY_ID_PATTERN.fullmatch(
        document["key_id"]
    ):
        raise PackContractError("fixture_schema", "key_id is invalid")
    if not isinstance(
        document["untrusted_key_id"], str
    ) or not KEY_ID_PATTERN.fullmatch(document["untrusted_key_id"]):
        raise PackContractError("fixture_schema", "untrusted_key_id is invalid")
    if not isinstance(document["base_pack"], Mapping):
        raise PackContractError("fixture_schema", "base_pack must be an object")

    recorded = document["recorded_results"]
    if not isinstance(recorded, list) or not recorded:
        raise PackContractError(
            "fixture_schema", "recorded_results must be a non-empty list"
        )
    recorded_ids = set()
    for index, case in enumerate(recorded):
        if not isinstance(case, Mapping):
            raise PackContractError(
                "fixture_schema", f"recorded_results[{index}] must be an object"
            )
        case_id = case.get("id")
        if not isinstance(case_id, str) or not PACK_NAME_PATTERN.fullmatch(case_id):
            raise PackContractError(
                "fixture_schema", f"recorded_results[{index}].id is invalid"
            )
        if case_id in recorded_ids:
            raise PackContractError(
                "fixture_schema", f"duplicate recorded id {case_id!r}"
            )
        recorded_ids.add(case_id)

    cases = document["cases"]
    if not isinstance(cases, list) or not cases:
        raise PackContractError("fixture_schema", "cases must be a non-empty list")
    ids = set()
    for index, case in enumerate(cases):
        if not isinstance(case, Mapping) or set(case) != CASE_FIELDS:
            raise PackContractError(
                "fixture_schema",
                f"cases[{index}] must have exactly {sorted(CASE_FIELDS)}",
            )
        case_id = case["id"]
        if not isinstance(case_id, str) or not PACK_NAME_PATTERN.fullmatch(case_id):
            raise PackContractError("fixture_schema", f"cases[{index}].id is invalid")
        if case_id in ids:
            raise PackContractError("fixture_schema", f"duplicate case id {case_id!r}")
        ids.add(case_id)
        if case["signing"] not in SIGNING_MODES:
            raise PackContractError(
                "fixture_schema", f"cases[{index}].signing is invalid"
            )
        patch = case["patch"]
        if not isinstance(patch, list):
            raise PackContractError(
                "fixture_schema", f"cases[{index}].patch must be a list"
            )
        for step in patch:
            if (
                not isinstance(step, list)
                or len(step) < 2
                or not all(
                    isinstance(segment, str) and segment for segment in step[:-1]
                )
            ):
                raise PackContractError(
                    "fixture_schema", f"cases[{index}] has an invalid patch step"
                )
        expected = case["expected"]
        if not isinstance(expected, Mapping) or set(expected) - EXPECTED_FIELDS:
            raise PackContractError(
                "fixture_schema", f"cases[{index}].expected is invalid"
            )
        if not isinstance(expected.get("valid"), bool):
            raise PackContractError(
                "fixture_schema", f"cases[{index}].expected.valid must be boolean"
            )
        if expected["valid"]:
            if set(expected) != {"valid"}:
                raise PackContractError(
                    "fixture_schema",
                    f"cases[{index}] valid cases must not carry a reason",
                )
        elif expected.get("reason") not in ISSUE_CODES:
            raise PackContractError(
                "fixture_schema", f"cases[{index}].expected.reason is unknown"
            )
    return document


def apply_patch(
    pack: Mapping[str, Any], patch: Sequence[Sequence[Any]]
) -> dict[str, Any]:
    """Apply a fixture patch: [path..., value], where null deletes the key."""
    result = json.loads(json.dumps(pack))
    for step in patch:
        *path, value = step
        target = result
        for segment in path[:-1]:
            target = target[segment]
        if value is None:
            del target[path[-1]]
        else:
            target[path[-1]] = value
    return result


def render_query_table(validated: ValidatedPack) -> str:
    """Render a validated pack's query plans as Markdown."""
    lines = [
        "| query | table | columns | OS | interval | snapshot | stability | sensitivity | consent owner | retention | row budget | fixture |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for plan in validated.queries:
        lines.append(
            f"| `{plan.name}` | `{plan.table}` | {', '.join(f'`{c}`' for c in plan.columns)} | "
            f"{', '.join(plan.operating_systems)} | {plan.interval} | {str(plan.snapshot).lower()} | "
            f"{plan.stability} | {plan.sensitivity} | {plan.consent_owner} | {plan.retention_purpose} | "
            f"{plan.row_budget} | `{plan.fixture}` |"
        )
    return "\n".join(lines)


def render_case_table(fixture: Mapping[str, Any]) -> str:
    """Render the fixture cases as Markdown."""
    lines = ["| case | signing | expected | reason |", "|---|---|---|---|"]
    for case in fixture["cases"]:
        expected = case["expected"]
        lines.append(
            f"| `{case['id']}` | {case['signing']} | "
            f"{'valid' if expected['valid'] else 'invalid'} | {expected.get('reason', '')} |"
        )
    return "\n".join(lines)
