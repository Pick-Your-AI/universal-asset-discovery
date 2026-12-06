"""Executable deployment topology, trust-zone, and isolation verifier (UAD-E17-WP06-T01 / #1283).

Stdlib-only Python 3.12 verifier covering:
  - Normative markdown table extraction and doc-fixture parity checks for
    docs/architecture/deployment-topology.md.
  - Connection invariant validation (direction, owner, service_identity,
    allowed_destination, data_classification, and absent BOINC/FAH execution controls).
  - One-way trust-boundary and staging-isolation policy evaluation
    (reverse-connection denial, direct DB denial, catalog->user_data denial,
    and staging->production isolation).
  - Bounded failure, backpressure, PostgreSQL outage, IdP outage, and
    disconnected-collector tabletop simulation (UAD-E17-WP06-T01-ST01 / #1306).
"""

from __future__ import annotations

import re
from typing import Any

REQUIRED_CONNECTION_FIELDS = (
    "connection_id",
    "source_zone",
    "destination_zone",
    "direction",
    "owner",
    "service_identity",
    "allowed_destination",
    "data_classification",
    "transport_profile",
    "boinc_fah_execution_controls",
)

ALLOWED_DIRECTIONS = frozenset(
    {
        "one_way_local_probe",
        "one_way_egress",
        "one_way_ingress",
        "one_way_internal",
        "denied_reverse",
        "denied_cross_zone",
    }
)

FORBIDDEN_EXECUTION_ACTIONS = frozenset(
    {
        "attach_project",
        "push_boinc_project_attach",
        "run_benchmarks",
        "start_workload",
        "trigger_fah_work_unit",
        "set_run_mode",
        "mutate_resource_ceiling",
        "exec",
        "execute",
    }
)

REQUIRED_FORBIDDEN_CATALOG_FIELDS = frozenset(
    {
        "device_id",
        "unit_serial",
        "serial_number",
        "tenant_id",
        "user_id",
        "raw_value",
    }
)

REQUIRED_FAILURE_IDS = frozenset(
    {
        "fail_ingestion_backpressure",
        "fail_postgresql_outage",
        "fail_idp_outage",
        "fail_disconnected_collector",
        "fail_denied_reverse_connection",
        "fail_denied_cross_zone_request",
    }
)


def parse_markdown_table(markdown_text: str, marker: str) -> list[dict[str, str]]:
    """Extract a marker-delimited markdown table as a list of row dicts."""
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    pattern = re.compile(
        re.escape(begin) + r"\s*(.*?)\s*" + re.escape(end),
        re.DOTALL,
    )
    match = pattern.search(markdown_text)
    if match is None:
        raise ValueError(f"Missing markdown table markers for '{marker}'")

    lines = [
        line.strip()
        for line in match.group(1).splitlines()
        if line.strip().startswith("|")
    ]
    if len(lines) < 3:
        raise ValueError(f"Markdown table '{marker}' must have header, separator, and rows")

    def split_row(row_line: str) -> list[str]:
        cells = [cell.strip() for cell in row_line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", cell) for cell in cells]

    headers = split_row(lines[0])
    rows: list[dict[str, str]] = []
    for data_line in lines[2:]:
        values = split_row(data_line)
        if len(values) != len(headers):
            raise ValueError(
                f"Row width mismatch in '{marker}': expected {len(headers)}, got {len(values)}"
            )
        rows.append(dict(zip(headers, values)))
    return rows


def validate_topology(topology: dict[str, Any]) -> list[str]:
    """Validate structural, trust-boundary, staging, and failure invariants.

    Returns a list of violation codes/messages (empty when valid).
    """
    violations: list[str] = []

    if topology.get("synthetic_only") is not True:
        violations.append("non_synthetic_fixture_rejected")
    if topology.get("contains_real_pii_or_serials") is not False:
        violations.append("real_pii_or_serials_forbidden")
    if topology.get("operational_approval_granted") is not False:
        violations.append("operational_approval_must_be_false")
    if topology.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_required")
    if topology.get("compute_execution_controls_present") is not False:
        violations.append("compute_execution_controls_must_be_absent")

    if tuple(topology.get("three_collections", ())) != (
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ):
        violations.append("three_collections_mismatch")

    if set(topology.get("forbidden_catalog_fields", ())) != REQUIRED_FORBIDDEN_CATALOG_FIELDS:
        violations.append("forbidden_catalog_fields_incomplete")

    zones = topology.get("trust_zones", [])
    zone_map = {z["zone_id"]: z for z in zones if isinstance(z, dict) and "zone_id" in z}
    for required_zone in ("TZ-0", "TZ-1", "TZ-2", "TZ-3", "TZ-4", "TZ-5", "TZ-6", "TZ-7", "TZ-8"):
        if required_zone not in zone_map:
            violations.append(f"missing_trust_zone:{required_zone}")

    tz1 = zone_map.get("TZ-1")
    if tz1 is not None and tz1.get("inbound_exposure") != "none":
        violations.append("tz1_must_have_zero_inbound_exposure")

    connections = topology.get("connections", [])
    if not connections:
        violations.append("missing_connections")

    for conn in connections:
        cid = conn.get("connection_id", "<unknown>")
        for field in REQUIRED_CONNECTION_FIELDS:
            val = conn.get(field)
            if val is None or (isinstance(val, str) and not val.strip()):
                violations.append(f"missing_connection_field:{cid}:{field}")
        if conn.get("direction") not in ALLOWED_DIRECTIONS:
            violations.append(f"invalid_direction:{cid}")
        if conn.get("boinc_fah_execution_controls") != "absent":
            violations.append(f"execution_controls_not_absent:{cid}")
        if conn.get("allowed") is True:
            src = conn.get("source_zone")
            dst = conn.get("destination_zone")
            if src not in zone_map or dst not in zone_map:
                violations.append(f"unknown_zone_in_allowed_connection:{cid}")
            if dst == "TZ-1" and src != "TZ-0":
                violations.append(f"reverse_connection_to_tz1_forbidden:{cid}")
            if src == "TZ-1" and dst == "TZ-5":
                violations.append(f"direct_collector_to_db_forbidden:{cid}")
        elif conn.get("allowed") is False:
            if not conn.get("deny_reason"):
                violations.append(f"denied_connection_missing_reason:{cid}")

    envs = topology.get("environments", [])
    env_names = {e.get("environment") for e in envs}
    if env_names != {"local_test", "staging", "production"}:
        violations.append("environments_incomplete")
    for unique_key in ("ca_bundle", "secret_namespace", "database_instance", "idp_issuer", "dns_scope"):
        seen_vals = [e.get(unique_key) for e in envs if e.get(unique_key)]
        if len(seen_vals) != len(envs) or len(set(seen_vals)) != len(envs):
            violations.append(f"environment_isolation_collision:{unique_key}")
    for env in envs:
        if env.get("cross_environment_bridge_allowed") is not False:
            violations.append(f"cross_env_bridge_must_be_false:{env.get('environment')}")
        if env.get("operational_approval_granted") is not False:
            violations.append(f"env_operational_approval_must_be_false:{env.get('environment')}")

    failures = topology.get("failures", [])
    failure_ids = {f.get("failure_id") for f in failures}
    if not REQUIRED_FAILURE_IDS.issubset(failure_ids):
        missing = sorted(REQUIRED_FAILURE_IDS - failure_ids)
        violations.append(f"missing_required_failures:{','.join(missing)}")
    for failure in failures:
        fid = failure.get("failure_id", "<unknown>")
        if not failure.get("user_visible_behavior"):
            violations.append(f"missing_user_visible_behavior:{fid}")
        if not failure.get("unaffected_or_isolated_zones"):
            violations.append(f"missing_isolated_zones:{fid}")
        policy = failure.get("retry_policy", {})
        max_attempts = policy.get("max_attempts")
        cap = policy.get("backoff_cap_seconds")
        stop_cond = policy.get("stop_condition")
        if not isinstance(max_attempts, int) or max_attempts < 0:
            violations.append(f"unbounded_max_attempts:{fid}")
        if not isinstance(cap, int) or cap < 0:
            violations.append(f"unbounded_backoff_cap:{fid}")
        if not stop_cond:
            violations.append(f"missing_stop_condition:{fid}")

    return violations


def evaluate_connection_request(
    topology: dict[str, Any],
    *,
    source_zone: str,
    destination_zone: str,
    service_identity: str,
    environment: str = "staging",
    target_environment: str = "staging",
    target_schema: str | None = None,
    allowed_destination: str | None = None,
    requested_action: str | None = None,
) -> dict[str, Any]:
    """Evaluate a cross-zone or intra-topology request fail-closed."""
    env_names = {e["environment"] for e in topology.get("environments", [])}
    if environment not in env_names or target_environment not in env_names:
        return {
            "allowed": False,
            "http_status": 403,
            "reason_code": "unknown_environment_rejected",
            "max_attempts": 0,
            "boinc_fah_execution_controls": "absent",
        }

    if environment != target_environment:
        return {
            "allowed": False,
            "http_status": 403,
            "reason_code": "cross_environment_bridge_denied",
            "max_attempts": 0,
            "boinc_fah_execution_controls": "absent",
        }

    if requested_action and requested_action in FORBIDDEN_EXECUTION_ACTIONS:
        if destination_zone == "TZ-1" and source_zone not in ("TZ-0", "TZ-1"):
            reason = "reverse_connection_denied"
        else:
            reason = "execution_controls_absent"
        return {
            "allowed": False,
            "http_status": 403,
            "reason_code": reason,
            "max_attempts": 0,
            "boinc_fah_execution_controls": "absent",
        }

    if destination_zone == "TZ-1" and source_zone != "TZ-0":
        return {
            "allowed": False,
            "http_status": 403,
            "reason_code": "reverse_connection_denied",
            "max_attempts": 0,
            "boinc_fah_execution_controls": "absent",
        }

    if source_zone == "TZ-1" and destination_zone == "TZ-5":
        return {
            "allowed": False,
            "http_status": 403,
            "reason_code": "direct_db_path_forbidden",
            "max_attempts": 0,
            "boinc_fah_execution_controls": "absent",
        }

    if service_identity == "role_catalog_maintainer" and target_schema == "user_data":
        return {
            "allowed": False,
            "http_status": 403,
            "reason_code": "catalog_to_userdata_forbidden",
            "max_attempts": 0,
            "boinc_fah_execution_controls": "absent",
        }

    if destination_zone == "TZ-EXEC":
        return {
            "allowed": False,
            "http_status": 403,
            "reason_code": "execution_blocked_passive_only",
            "max_attempts": 0,
            "boinc_fah_execution_controls": "absent",
        }

    for conn in topology.get("connections", []):
        if (
            conn.get("source_zone") == source_zone
            and conn.get("destination_zone") == destination_zone
            and conn.get("service_identity") == service_identity
            and (
                allowed_destination is None
                or conn.get("allowed_destination") == allowed_destination
            )
        ):
            if conn.get("allowed") is True:
                return {
                    "allowed": True,
                    "http_status": 200,
                    "reason_code": "allowed",
                    "connection_id": conn["connection_id"],
                    "direction": conn["direction"],
                    "owner": conn["owner"],
                    "allowed_destination": conn["allowed_destination"],
                    "data_classification": conn["data_classification"],
                    "boinc_fah_execution_controls": conn["boinc_fah_execution_controls"],
                }
            return {
                "allowed": False,
                "http_status": 403,
                "reason_code": conn.get("deny_reason", "cross_zone_denied"),
                "max_attempts": 0,
                "boinc_fah_execution_controls": conn.get("boinc_fah_execution_controls", "absent"),
            }

    return {
        "allowed": False,
        "http_status": 403,
        "reason_code": "unclassified_interface_rejected",
        "max_attempts": 0,
        "boinc_fah_execution_controls": "absent",
    }


def simulate_failure_handling(
    topology: dict[str, Any],
    *,
    failure_id: str,
    attempts: int,
    buffered_records: int = 0,
    buffer_capacity_records: int = 1000,
    buffer_age_hours: int = 0,
    enrolled_collector_mtls_valid: bool = True,
) -> dict[str, Any]:
    """Simulate bounded retry, stop condition, and user-visible behavior for a failure mode."""
    failures = {f["failure_id"]: f for f in topology.get("failures", [])}
    if failure_id not in failures:
        return {
            "known_failure": False,
            "stopped": True,
            "stop_reason": "unknown_failure_fail_closed",
            "http_status": 503,
            "user_visible_code": "UAD_DEPENDENCY_UNAVAILABLE",
            "plaintext_fallback": False,
        }

    failure = failures[failure_id]
    policy = failure["retry_policy"]
    max_attempts = policy["max_attempts"]
    base = policy["backoff_base_seconds"]
    cap = policy["backoff_cap_seconds"]
    max_ttl = policy.get("max_buffer_ttl_hours")

    stopped = False
    stop_reason: str | None = None
    next_backoff_seconds = 0

    if max_attempts == 0:
        stopped = True
        stop_reason = policy["stop_condition"]
    elif buffered_records >= buffer_capacity_records:
        stopped = True
        stop_reason = policy["stop_condition"]
    elif max_ttl is not None and buffer_age_hours >= max_ttl:
        stopped = True
        stop_reason = policy["stop_condition"]
    elif attempts >= max_attempts:
        stopped = True
        stop_reason = policy["stop_condition"]
    else:
        step = max(0, attempts - 1)
        next_backoff_seconds = min(cap, base * (2**step))

    result: dict[str, Any] = {
        "known_failure": True,
        "failure_id": failure_id,
        "surfaced_at_zone": failure["surfaced_at_zone"],
        "unaffected_or_isolated_zones": list(failure["unaffected_or_isolated_zones"]),
        "http_status": failure["http_status"],
        "user_visible_code": failure["user_visible_error_code"],
        "user_visible_behavior": failure["user_visible_behavior"],
        "retryable": failure["retryable"],
        "stopped": stopped,
        "stop_reason": stop_reason,
        "next_backoff_seconds": next_backoff_seconds,
        "plaintext_fallback": False,
    }

    if failure_id == "fail_disconnected_collector":
        result["user_visible_state"] = "stale_or_offline"
    if failure_id == "fail_idp_outage":
        result["enrolled_ingest_allowed"] = bool(enrolled_collector_mtls_valid)
        result["interactive_login_allowed"] = False

    return result


def verify_passive_observation_flow(
    topology: dict[str, Any],
    flow: dict[str, Any],
) -> dict[str, Any]:
    """Verify a synthetic passive observation flow end-to-end against the topology."""
    conn_map = {c["connection_id"]: c for c in topology.get("connections", [])}
    persisted_schemas: set[str] = set()
    visited_connections: list[str] = []

    for hop in flow.get("hops", []):
        cid = hop["connection_id"]
        if cid not in conn_map:
            return {"valid": False, "reason": f"unknown_connection:{cid}"}
        conn = conn_map[cid]
        if conn.get("allowed") is not True:
            return {"valid": False, "reason": f"denied_connection_used:{cid}"}
        if conn.get("boinc_fah_execution_controls") != "absent":
            return {"valid": False, "reason": f"execution_controls_present:{cid}"}
        if hop.get("action") in FORBIDDEN_EXECUTION_ACTIONS:
            return {"valid": False, "reason": f"forbidden_execution_action:{cid}"}
        schema = hop.get("persisted_schema")
        if schema is not None:
            persisted_schemas.add(schema)
        visited_connections.append(cid)

    if persisted_schemas != {"user_data"}:
        return {
            "valid": False,
            "reason": f"unexpected_persisted_schemas:{sorted(persisted_schemas)}",
        }
    if flow.get("expected_catalog_writes") != 0:
        return {"valid": False, "reason": "catalog_writes_must_be_zero_in_passive_flow"}
    if flow.get("expected_execution_controls_invoked") != 0:
        return {"valid": False, "reason": "execution_controls_must_be_zero"}

    return {
        "valid": True,
        "visited_connections": visited_connections,
        "persisted_schemas": sorted(persisted_schemas),
        "unknown_fields_explicit": list(flow.get("unknown_fields_explicit", [])),
    }


def verify_doc_parity(doc_text: str, topology: dict[str, Any]) -> list[str]:
    """Verify exact parity between docs/architecture/deployment-topology.md and the fixture."""
    violations: list[str] = []

    tz_rows = parse_markdown_table(doc_text, "trust-zones")
    if [r["Zone ID"] for r in tz_rows] != [z["zone_id"] for z in topology["trust_zones"]]:
        violations.append("trust_zones_doc_table_mismatch")

    conn_rows = parse_markdown_table(doc_text, "connection-matrix")
    if [r["Connection ID"] for r in conn_rows] != [c["connection_id"] for c in topology["connections"]]:
        violations.append("connection_ids_doc_table_mismatch")
    for row, conn in zip(conn_rows, topology["connections"]):
        expected_edge = f"{conn['source_zone']} -> {conn['destination_zone']}"
        if row["Source -> Dest"] != expected_edge:
            violations.append(f"connection_edge_mismatch:{conn['connection_id']}")
        for col, key in (
            ("Direction", "direction"),
            ("Owner", "owner"),
            ("Service Identity", "service_identity"),
            ("Allowed Destination", "allowed_destination"),
            ("Data Classification", "data_classification"),
            ("Transport Profile", "transport_profile"),
            ("BOINC/FAH Execution Controls", "boinc_fah_execution_controls"),
        ):
            if row[col] != conn[key]:
                violations.append(f"connection_field_mismatch:{conn['connection_id']}:{key}")

    env_rows = parse_markdown_table(doc_text, "staging-isolation")
    if [r["Environment"] for r in env_rows] != [e["environment"] for e in topology["environments"]]:
        violations.append("staging_isolation_doc_table_mismatch")

    fail_rows = parse_markdown_table(doc_text, "failure-isolation-matrix")
    if [r["Failure ID"] for r in fail_rows] != [f["failure_id"] for f in topology["failures"]]:
        violations.append("failure_isolation_doc_table_mismatch")

    return violations
