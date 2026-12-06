"""Policy, test tiers, runtime acceptance boundaries, and safety guards for Fleet/osquery integration testing.

Stdlib only (Python 3.12+). Phase 2 end-to-end integration qualification policy
for ``UAD-E09-WP19-T01`` (#666) and ``UAD-E09-WP19-T01-ST01`` (#688), operating
strictly after the Phase 1 passive inventory gate.

Guarantees:
- Zero network egress, zero socket calls, zero subprocesses, zero host scans,
  zero privilege escalation, and zero device actions.
- Zero mutating Fleet endpoints touched: only ``GET /api/v1/fleet/*`` read-only
  endpoints and allowlisted read-only recorded osquery tables may execute.
- Explicit separation between verified offline test tiers (F0/F1 synthetic and
  recorded contract replay) and unverified OS / edition / managed-fleet runtime
  acceptance claims (``untested_claims_counted_as_pass == 0``).
- Three-collection separation: unit-specific observations and quarantine records
  remain in ``user_data`` (``catalog_id: None``, ``match_confidence: None``),
  host-free software metadata remains in ``software_catalog``, and
  ``hardware_catalog`` receives zero writes.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import importlib.util
from pathlib import Path
import sys
from typing import Any
from urllib.parse import urlparse


def _load_sibling(module_name: str, path: Path):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[2]

wp03_policy = _load_sibling(
    "e09_wp03_fleet_api_integration_policy",
    _ROOT / "collectors/fleet/fleet-api-integration/e09_wp03_fleet_api_integration_policy.py",
)
wp15_policy = _load_sibling(
    "e09_wp15_query_result_normalization_policy",
    _ROOT / "collectors/fleet/query-result-normalization/e09_wp15_query_result_normalization_policy.py",
)
wp16_policy = _load_sibling(
    "e09_wp16_fleet_device_identity_mapping_policy",
    _ROOT / "collectors/fleet/fleet-device-identity-mapping/e09_wp16_fleet_device_identity_mapping_policy.py",
)
wp17_policy = _load_sibling(
    "e09_wp17_source_provenance_policy",
    _ROOT / "collectors/fleet/source-provenance/e09_wp17_source_provenance_policy.py",
)
wp18_policy = _load_sibling(
    "e09_wp18_fleet_synchronization_policy",
    _ROOT / "collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization_policy.py",
)

SCHEMA_VERSION = "1.0.0"
ENVELOPE_SCHEMA_VERSION = "2.0.0"
FLEET_PIN = wp03_policy.FLEET_PIN
FLEET_VERSION = wp03_policy.FLEET_VERSION
FLEET_COMMIT = wp03_policy.FLEET_COMMIT
FLEET_DOCS_URL = wp03_policy.FLEET_DOCS_URL
OSQUERY_PIN = wp03_policy.OSQUERY_PIN
OSQUERY_SCHEMA_URL = wp17_policy.OSQUERY_SCHEMA_URL
COLLECTOR_VERSION = "uad-fleet-integration-testing/1.0.0"

UPSTREAM_LICENSE_EXPRESSION = (
    "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)"
)
SELECTED_LICENSE_ROUTE = None
VENDORS_UPSTREAM_SOURCE = False

USER_DATA_COLLECTION = "user_data"
SOFTWARE_CATALOG_COLLECTION = "software_catalog"
HARDWARE_CATALOG_COLLECTION = "hardware_catalog"

ALLOWED_TEST_TIERS = (
    "tier_1_contract_schema",
    "tier_2_no_egress_mock_fleet_rest",
    "tier_3_recorded_osquery_pipeline",
    "tier_4_e2e_sync_identity_provenance",
)

TEST_TIER_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "id": "tier_1_contract_schema",
        "evidence_grade": "offline-synthetic",
        "scope": "Fixture schema, upstream pins (fleet-v4.62.0, osquery 5.14.1), license separation, and three-collection invariants",
        "no_egress_required": True,
        "proves_runtime_acceptance": False,
    },
    {
        "id": "tier_2_no_egress_mock_fleet_rest",
        "evidence_grade": "offline-replay",
        "scope": "Fake Fleet REST handshake, pagination, 429/503 partition retries, 3xx redirect refusal, 401/403 revocation, 402 edition gate, and pre-wire write refusal",
        "no_egress_required": True,
        "proves_runtime_acceptance": False,
    },
    {
        "id": "tier_3_recorded_osquery_pipeline",
        "evidence_grade": "offline-replay",
        "scope": "Recorded osquery 5.14.1 tables, query shape/column guards, malformed/redacted rows, 64-bit precision, and explicit unknown timestamps",
        "no_egress_required": True,
        "proves_runtime_acceptance": False,
    },
    {
        "id": "tier_4_e2e_sync_identity_provenance",
        "evidence_grade": "offline-replay",
        "scope": "Composed WP16 identity isolation -> WP18 staged sync/resume/revocation -> WP17 sanitized raw_ref & field backreferences -> E02 v2 envelope validation",
        "no_egress_required": True,
        "proves_runtime_acceptance": False,
    },
)

UNTESTED_RUNTIME_CLAIMS: tuple[dict[str, Any], ...] = (
    {
        "id": "live_fleet_server_runtime",
        "category": "managed-fleet",
        "status": "not-yet-verified",
        "counts_as_pass": False,
        "owner": "FLEET_RUNTIME_OPERATOR",
        "required_acceptance_gate": "managed-fleet-sandbox-qualification",
        "reason": "Offline replay uses MockRestTransport only; live Fleet v4.62.0 server HTTP/TLS, MySQL/Redis, and real Observer token revocation are unexecuted.",
    },
    {
        "id": "live_osquery_agent_execution",
        "category": "os-runtime",
        "status": "not-yet-verified",
        "counts_as_pass": False,
        "owner": "OSQUERY_ENDPOINT_OPERATOR",
        "required_acceptance_gate": "host-agent-sandbox-qualification",
        "reason": "No osqueryd or osqueryi binary is executed; recorded table rows do not qualify live osquery 5.14.1 daemon behavior or scheduling jitter on real endpoints.",
    },
    {
        "id": "native_os_and_permission_runtime",
        "category": "os-permission",
        "status": "not-yet-verified",
        "counts_as_pass": False,
        "owner": "PLATFORM_COMPATIBILITY_OWNER",
        "required_acceptance_gate": "native-os-matrix-qualification",
        "reason": "Linux (dpkg/rpm/systemd), macOS (TCC/launchd/macadmins extension), and Windows (WMI/services/programs) host privileges are simulated, not run on native OSes.",
    },
    {
        "id": "fleet_premium_edition_runtime",
        "category": "edition",
        "status": "not-yet-verified",
        "counts_as_pass": False,
        "owner": "FLEET_RUNTIME_OPERATOR",
        "required_acceptance_gate": "licensed-fleet-premium-qualification",
        "reason": "Fleet Premium team_id filtering and /api/v1/fleet/teams authorization are asserted against synthetic 200/402 fixtures rather than a licensed Premium server.",
    },
    {
        "id": "managed_fleet_mdm_and_enrollment",
        "category": "managed-fleet",
        "status": "not-yet-verified",
        "counts_as_pass": False,
        "owner": "RELEASE_MANAGER",
        "required_acceptance_gate": "mdm-enrollment-qualification",
        "reason": "Live orbit/fleetd enrollment, MDM profile verification, and mobile platforms (ios, ipados, android remain unsupported_for_os) are not verified.",
    },
    {
        "id": "postgresql_three_collection_persistence",
        "category": "database",
        "status": "not-yet-verified",
        "counts_as_pass": False,
        "owner": "DATABASE_ENGINEER",
        "required_acceptance_gate": "database-postgres-lane",
        "reason": "In-memory stores verify collection isolation; physical PostgreSQL user_data, hardware_catalog, and software_catalog migrations and RLS are verified separately in database/.",
    },
    {
        "id": "phase2_compute_opt_in_execution",
        "category": "compute-consent",
        "status": "not-yet-verified",
        "counts_as_pass": False,
        "owner": "CONSENT_GOVERNANCE_OWNER",
        "required_acceptance_gate": "separate-compute-opt-in-gate",
        "reason": "Passive discovery consent never authorizes BOINC or Folding@home compute execution; separate opt-in workflows are out of scope for E09 integration qualification.",
    },
)

ALLOWED_DISPOSITIONS = frozenset(
    set(wp15_policy.DISPOSITIONS)
    | set(wp16_policy.DISPOSITIONS)
    | set(wp17_policy.DISPOSITIONS)
    | set(wp18_policy.DISPOSITIONS)
    | {"skipped"}
)

MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

MUTATING_PATH_MARKERS = (
    "/scripts/run",
    "/queries/run",
    "/run",
    "/lock",
    "/unlock",
    "/wipe",
    "/enroll",
    "/enroll_secret",
    "/enroll_secrets",
    "/setup",
    "/users",
    "/policies",
    "/carves",
    "/mdm/",
)

ALLOWED_READ_ONLY_PATH_PREFIXES = (
    "/api/v1/fleet/version",
    "/api/v1/fleet/me",
    "/api/v1/fleet/hosts",
    "/api/v1/fleet/labels",
    "/api/v1/fleet/software/versions",
    "/api/v1/fleet/software/titles",
    "/api/v1/fleet/teams",
    "/api/v1/fleet/queries",
)

FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "host_id",
        "hardware_serial",
        "board_serial",
        "hostname",
        "primary_ip",
        "primary_mac",
        "node_key",
        "enroll_secret",
        "token",
        "raw_value",
        "raw_ref",
    }
)


def is_mutating_fleet_request(method: str, path: str) -> tuple[bool, str]:
    """Return ``(is_mutating, reason)`` for a Fleet REST method and path.

    Read-only Fleet integration requires ``GET`` against an allowlisted
    read-only ``/api/v1/fleet/*`` surface (excluding ``/mdm/`` write actions or
    ``enroll_secret`` paths).
    """
    norm_method = str(method or "").strip().upper()
    parsed = urlparse(str(path or "").strip())
    norm_path = parsed.path or str(path or "").strip()

    if norm_method != "GET":
        return True, f"non-GET HTTP method {norm_method!r} is prohibited"

    lower_path = norm_path.lower()
    for marker in MUTATING_PATH_MARKERS:
        if marker == "/mdm/":
            # Read-only GET /api/v1/fleet/hosts/{id}/mdm is permitted; actions under /mdm/... are not
            if "/mdm/" in lower_path and not lower_path.endswith("/mdm"):
                return True, f"mutating MDM action path {norm_path!r} is prohibited"
        elif marker in lower_path:
            return True, f"prohibited mutating/secret path marker {marker!r} in {norm_path!r}"

    if not any(lower_path.startswith(prefix) for prefix in ALLOWED_READ_ONLY_PATH_PREFIXES):
        return True, f"unapproved Fleet REST path {norm_path!r}"

    return False, "ok"


def capabilities() -> dict[str, Any]:
    """Return the canonical capability surface for WP19 integration testing."""
    return {
        "schema_version": SCHEMA_VERSION,
        "envelope_schema_version": ENVELOPE_SCHEMA_VERSION,
        "fleet_pin": FLEET_PIN,
        "osquery_pin": OSQUERY_PIN,
        "collector_version": COLLECTOR_VERSION,
        "phase": "phase_2_passive_inventory_integration",
        "requires_phase1_gate": True,
        "no_egress": True,
        "device_actions_allowed": False,
        "mutating_endpoints_allowed": False,
        "read_only": True,
        "collections": [
            USER_DATA_COLLECTION,
            HARDWARE_CATALOG_COLLECTION,
            SOFTWARE_CATALOG_COLLECTION,
        ],
        "creates_hardware_catalog_writes": False,
        "runtime_acceptance_claimed": False,
        "untested_claims_counted_as_pass": 0,
        "test_tiers": list(ALLOWED_TEST_TIERS),
        "untested_runtime_claim_ids": [c["id"] for c in UNTESTED_RUNTIME_CLAIMS],
        "verified_oses": sorted(wp17_policy.KNOWN_RUNTIME_OSES),
        "unsupported_oses": sorted(wp17_policy.UNSUPPORTED_MOBILE_OSES),
        "supported_editions": sorted(wp03_policy.ALLOWED_EDITIONS),
    }


def render_test_tiers_table() -> str:
    """Render deterministic Markdown table of verified offline test tiers."""
    lines = [
        "| tier id | evidence grade | no egress | proves runtime acceptance | scope |",
        "|---|---|---|---|---|",
    ]
    for tier in TEST_TIER_DEFINITIONS:
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{tier['id']}`",
                    f"`{tier['evidence_grade']}`",
                    str(tier["no_egress_required"]).lower(),
                    str(tier["proves_runtime_acceptance"]).lower(),
                    tier["scope"],
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def render_untested_claims_table() -> str:
    """Render deterministic Markdown table of explicit untested runtime claims."""
    lines = [
        "| claim id | category | status | counts as pass | owner | required gate | reason |",
        "|---|---|---|---|---|---|---|",
    ]
    for claim in UNTESTED_RUNTIME_CLAIMS:
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{claim['id']}`",
                    f"`{claim['category']}`",
                    f"`{claim['status']}`",
                    str(claim["counts_as_pass"]).lower(),
                    f"`{claim['owner']}`",
                    f"`{claim['required_acceptance_gate']}`",
                    claim["reason"],
                ]
            )
            + " |"
        )
    return "\n".join(lines)


def check_software_catalog_isolation(records: Sequence[Mapping[str, Any]]) -> list[str]:
    """Return violation messages if any software_catalog record leaks device/unit/PII keys or wrong collection_target."""
    violations: list[str] = []
    for idx, rec in enumerate(records):
        if rec.get("collection_target") not in (None, SOFTWARE_CATALOG_COLLECTION):
            violations.append(
                f"software_catalog[{idx}] wrong collection_target {rec.get('collection_target')!r}"
            )
        for key in FORBIDDEN_CATALOG_UNIT_KEYS:
            if key in rec and rec[key] is not None:
                violations.append(f"software_catalog[{idx}] contains unit/PII key {key!r}")
    return violations
