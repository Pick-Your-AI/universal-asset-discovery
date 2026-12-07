"""Executable verifier for UAD-E19-WP06-T01 (#1415) and ST01 (#1436).

Stdlib-only Python 3.12+ verifier validating ``docs/sources/integration-matrix.md``
against ``tests/fixtures/sources/e19-wp06-adapter-capability-matrix.json`` and the
repository's pinned adapter contracts (BOINC, Folding@home, Fleet, osquery):

  - Strict adapter ordering: BOINC -> Folding@home -> Fleet -> osquery.
  - Normative markdown table parity across ``source-pins``,
    ``adapter-operating-matrix``, ``platform-permission-matrix``, and
    ``synthetic-evidence-bindings``.
  - Every adapter row distinguishes ``supported``, ``denied``, and ``unknown``
    outcomes and keeps missing/unverified evidence explicitly ``unknown``.
  - Zero passive workload execution described, zero undocumented permission
    bypasses claimed, and zero production verification claimed.
  - Pinned SHA-256 digests, relative markdown links, synthetic v1 observation
    envelopes (``user_data`` only), and upstream adapter cross-checks.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

EXPECTED_ADAPTER_ORDER = ("boinc", "foldingathome", "fleet", "osquery")
ALLOWED_PLATFORM_STATUSES = frozenset({"supported", "unknown", "unsupported"})
OUTCOME_DOMAINS = frozenset({"supported", "denied", "unknown"})
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

FORBIDDEN_UNIT_KEYS_FOR_CATALOG = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "host_cpid",
        "serial_number",
        "unit_serial",
        "hardware_serial",
        "board_serial",
        "mac_address",
        "primary_mac",
        "ip_addr",
        "primary_ip",
        "gui_rpc_auth",
        "passkey",
        "node_key",
        "enroll_secret",
    }
)

FORBIDDEN_BYPASS_CLAIMS = (
    "edit config.xml to bypass",
    "modify config.xml to bypass",
    "bypass origin",
    "bypass tcc",
    "bypass full disk access",
    "chmod gui_rpc_auth",
    "escalate to root",
    "sudo osquery",
    "fallback to port 36330",
    "production_verified: true",
    "production_verified=true",
    "operational_approval_granted: true",
    "operational_approval_granted=true",
    "undocumented_bypass_claimed: true",
    "undocumented_bypass_claimed=true",
)

FORBIDDEN_WORKLOAD_SNIPPET_PATTERNS = (
    re.compile(r"\brun_benchmarks\b"),
    re.compile(r"\bproject_attach\b"),
    re.compile(r"\bset_run_mode\b"),
    re.compile(r"\bset_gpu_mode\b"),
    re.compile(r'"cmd"\s*:\s*"state"'),
    re.compile(r'"action"\s*:\s*"fold"'),
    re.compile(r"/api/v1/fleet/scripts/run"),
    re.compile(r"/api/v1/fleet/queries/\S+/run"),
    re.compile(r"/api/v1/fleet/hosts/\S+/(?:lock|unlock|wipe)"),
)


class IntegrationMatrixError(ValueError):
    """Fail-closed validation error with a machine-readable disposition code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def load_module(mod_name: str, path: Path) -> Any:
    """Load a python module from path, registering sys.modules before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise IntegrationMatrixError("module_load_failed", f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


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
        raise IntegrationMatrixError("missing_table_marker", f"missing markers for {marker!r}")

    lines = [
        line.strip()
        for line in match.group(1).splitlines()
        if line.strip().startswith("|")
    ]
    if len(lines) < 3:
        raise IntegrationMatrixError("malformed_table", f"table {marker!r} needs header, separator, rows")

    def split_row(row_line: str) -> list[str]:
        cells = [cell.strip() for cell in row_line.strip("|").split("|")]
        return [re.sub(r"^`(.*)`$", r"\1", cell) for cell in cells]

    headers = split_row(lines[0])
    rows: list[dict[str, str]] = []
    for data_line in lines[2:]:
        values = split_row(data_line)
        if len(values) != len(headers):
            raise IntegrationMatrixError(
                "row_width_mismatch",
                f"{marker!r}: expected {len(headers)} cells, got {len(values)}",
            )
        rows.append(dict(zip(headers, values)))
    return rows


def verify_pinned_inputs(repo_root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify every pinned input path exists and matches its recorded sha256 digest."""
    errors: list[str] = []
    pinned = fixture.get("pinned_inputs")
    if not isinstance(pinned, list) or not pinned:
        return ["missing_pinned_inputs:fixture must declare non-empty pinned_inputs"]
    for item in pinned:
        rel_path = item.get("path")
        expected = item.get("sha256")
        if not isinstance(rel_path, str) or not isinstance(expected, str):
            errors.append("invalid_pinned_entry:path and sha256 must be strings")
            continue
        target = (repo_root / rel_path).resolve()
        if not target.is_file():
            errors.append(f"missing_pinned_file:{rel_path}")
            continue
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return errors


def verify_relative_links(doc_path: Path, repo_root: Path) -> list[str]:
    """Verify every relative markdown link in doc_path resolves inside repo_root."""
    errors: list[str] = []
    text = doc_path.read_text(encoding="utf-8")
    links = [
        m.group(1).strip()
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text)
        if not m.group(1).strip().startswith(("http://", "https://", "#"))
    ]
    if not links:
        return ["missing_relative_links:expected relative evidence links"]
    for target in links:
        target_clean = target.split("#", 1)[0]
        resolved = (doc_path.parent / target_clean).resolve()
        if not resolved.exists():
            errors.append(f"broken_relative_link:{target}")
        elif not str(resolved).startswith(str(repo_root.resolve())):
            errors.append(f"link_escapes_repo:{target}")
    return errors


def verify_no_passive_workload_execution(doc_text: str, fixture: dict[str, Any]) -> list[str]:
    """Ensure neither code/JSON blocks in docs nor fixture flags describe passive workload execution."""
    errors: list[str] = []
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_policy_violation:passive_discovery_only must be true")
    if fixture.get("compute_opt_in_required") is not True:
        errors.append("passive_policy_violation:compute_opt_in_required must be true")

    # Executable / sample blocks in markdown must never contain compute or write commands.
    for lang, body in re.findall(r"```([a-zA-Z0-9_-]*)\n(.*?)```", doc_text, flags=re.DOTALL):
        if lang.lower() == "text":
            continue
        for pat in FORBIDDEN_WORKLOAD_SNIPPET_PATTERNS:
            if pat.search(body):
                errors.append(f"forbidden_workload_in_example_block:{pat.pattern}")

    for row in fixture.get("adapter_rows", []):
        if row.get("passive_only_verified") is not True:
            errors.append(f"passive_only_not_verified:{row.get('row_id')}")
        # Note: FAH Bastet legitimately allows reading the `config` state branch while
        # denying client->backend `cmd: "config"` writes (see e05/upstream.json).
        allowed = set(row.get("allowlisted_reads", []))
        denied = set(row.get("denied_writes", []))
        overlap = allowed & denied
        if row.get("adapter_id") == "foldingathome":
            overlap.discard("config")
        for read_item in sorted(overlap):
            errors.append(f"allowlist_contains_denied_write:{row.get('row_id')}:{read_item}")

    for sample in fixture.get("synthetic_examples", []):
        norm = sample.get("envelope", {}).get("normalized_value", {})
        if norm.get("compute_opt_in") not in (None, "off"):
            errors.append(f"sample_compute_opt_in_not_off:{sample.get('adapter_id')}")

    return errors


def verify_no_bypass_or_production_claims(doc_text: str, fixture: dict[str, Any]) -> list[str]:
    """Ensure no row or doc claims undocumented permission bypass or production verification."""
    errors: list[str] = []
    if fixture.get("production_verified") is not False:
        errors.append("production_verification_claimed:top-level production_verified must be false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_claimed:operational_approval_granted must be false")
    if fixture.get("undocumented_bypass_claimed") is not False:
        errors.append("undocumented_bypass_claimed:top-level undocumented_bypass_claimed must be false")

    lower_doc = doc_text.lower()
    for phrase in FORBIDDEN_BYPASS_CLAIMS:
        if phrase in lower_doc:
            errors.append(f"forbidden_claim_in_doc:{phrase}")

    for pin in fixture.get("source_pins", []):
        if pin.get("production_verified") is not False:
            errors.append(f"pin_claims_production_verified:{pin.get('adapter_id')}")
    for row in fixture.get("adapter_rows", []):
        if row.get("undocumented_bypass_claimed") is not False:
            errors.append(f"row_claims_bypass:{row.get('row_id')}")
        if row.get("production_verified") is not False:
            errors.append(f"row_claims_production_verified:{row.get('row_id')}")
    return errors


def verify_doc_parity(doc_text: str, fixture: dict[str, Any]) -> list[str]:
    """Check strict ordering, table parity, outcome distinctions, and evidence bindings."""
    errors: list[str] = []

    if tuple(fixture.get("adapter_order", ())) != EXPECTED_ADAPTER_ORDER:
        errors.append(f"unexpected_adapter_order:{fixture.get('adapter_order')}")

    # 1. Source pins table
    doc_pins = parse_markdown_table(doc_text, "source-pins")
    fx_pins = fixture.get("source_pins", [])
    if [r["Adapter (`adapter_id`)"] for r in doc_pins] != list(EXPECTED_ADAPTER_ORDER):
        errors.append("source_pins_order_mismatch:doc must order boinc, foldingathome, fleet, osquery")
    if [p["adapter_id"] for p in fx_pins] != list(EXPECTED_ADAPTER_ORDER):
        errors.append("fixture_source_pins_order_mismatch")
    if len(doc_pins) == len(fx_pins):
        for doc_r, fx_r in zip(doc_pins, fx_pins):
            if fx_r["pinned_commit_or_tag"] not in doc_r["Pinned Source Version / Commit"]:
                errors.append(f"pin_version_mismatch:{fx_r['adapter_id']}")
            if doc_r["Production Verified"] != "false":
                errors.append(f"doc_pin_claims_production_verified:{fx_r['adapter_id']}")

    # 2. Adapter operating matrix table
    doc_rows = parse_markdown_table(doc_text, "adapter-operating-matrix")
    fx_rows = fixture.get("adapter_rows", [])
    if [r["Row ID"] for r in doc_rows] != [r["row_id"] for r in fx_rows]:
        errors.append("adapter_matrix_row_id_mismatch")

    seen_adapter_order: list[str] = []
    for doc_r, fx_r in zip(doc_rows, fx_rows):
        aid = fx_r["adapter_id"]
        if not seen_adapter_order or seen_adapter_order[-1] != aid:
            seen_adapter_order.append(aid)
        if doc_r["Adapter"] != aid:
            errors.append(f"row_adapter_mismatch:{fx_r['row_id']}")
        if fx_r["pinned_source_version"].split(" ", 1)[0] not in doc_r["Source Version"]:
            errors.append(f"row_version_mismatch:{fx_r['row_id']}")
        # Every row must distinguish supported, denied, and unknown outcomes.
        outcomes = fx_r.get("outcomes", {})
        if set(outcomes) != OUTCOME_DOMAINS:
            errors.append(f"row_missing_outcome_keys:{fx_r['row_id']}")
        for col_name, outcome_key in (
            ("`supported` Outcome", "supported"),
            ("`denied` Outcome", "denied"),
            ("`unknown` Outcome", "unknown"),
        ):
            if not doc_r.get(col_name, "").strip():
                errors.append(f"doc_empty_outcome:{fx_r['row_id']}:{outcome_key}")
            if not str(outcomes.get(outcome_key, "")).strip():
                errors.append(f"fixture_empty_outcome:{fx_r['row_id']}:{outcome_key}")
        for req_col in ("Read Surface", "Per-Platform Permission", "Privacy & Collections", "Fallback Behavior", "Evidence Binding"):
            if not doc_r.get(req_col, "").strip():
                errors.append(f"doc_empty_cell:{fx_r['row_id']}:{req_col}")
        if not fx_r.get("evidence_bindings"):
            errors.append(f"missing_evidence_bindings:{fx_r['row_id']}")

    if tuple(seen_adapter_order) != EXPECTED_ADAPTER_ORDER:
        errors.append(f"adapter_rows_order_mismatch:{seen_adapter_order}")

    # 3. Platform permission matrix table
    doc_plat = parse_markdown_table(doc_text, "platform-permission-matrix")
    fx_plat = fixture.get("platform_permission_matrix", [])
    if len(doc_plat) != len(fx_plat):
        errors.append(f"platform_matrix_length_mismatch:{len(doc_plat)}!={len(fx_plat)}")
    else:
        for doc_p, fx_p in zip(doc_plat, fx_plat):
            if doc_p["Adapter"] != fx_p["adapter_id"] or doc_p["Platform"] != fx_p["platform"]:
                errors.append(f"platform_row_mismatch:{fx_p['adapter_id']}:{fx_p['platform']}")
            if doc_p["Support State"] != fx_p["status"]:
                errors.append(f"platform_status_mismatch:{fx_p['adapter_id']}:{fx_p['platform']}")
            if fx_p["status"] not in ALLOWED_PLATFORM_STATUSES:
                errors.append(f"invalid_platform_status:{fx_p['adapter_id']}:{fx_p['platform']}")

    # 4. Synthetic evidence bindings table
    doc_ev = parse_markdown_table(doc_text, "synthetic-evidence-bindings")
    fx_ex = fixture.get("synthetic_examples", [])
    if len(doc_ev) != len(fx_ex):
        errors.append("synthetic_evidence_bindings_length_mismatch")
    else:
        for doc_e, fx_e in zip(doc_ev, fx_ex):
            if doc_e["Adapter"] != fx_e["adapter_id"]:
                errors.append(f"evidence_binding_adapter_mismatch:{fx_e['adapter_id']}")
            if doc_e["Sample Record ID"] != fx_e["envelope"]["source_record_id"]:
                errors.append(f"evidence_binding_record_mismatch:{fx_e['adapter_id']}")
            if doc_e["Target Collection"] != "user_data":
                errors.append(f"evidence_binding_collection_violation:{fx_e['adapter_id']}")
            if doc_e["Undocumented Bypass"] != "false" or doc_e["Production Verified"] != "false":
                errors.append(f"evidence_binding_claim_violation:{fx_e['adapter_id']}")

    return errors


def verify_three_collections_and_examples(
    fixture: dict[str, Any],
    obs_schema: dict[str, Any],
) -> list[str]:
    """Validate synthetic v1 envelopes and three-collections isolation rules."""
    errors: list[str] = []
    required = set(obs_schema["required"])
    allowed_props = set(obs_schema["properties"])
    examples = fixture.get("synthetic_examples", [])
    if [ex.get("adapter_id") for ex in examples] != list(EXPECTED_ADAPTER_ORDER):
        errors.append("synthetic_examples_must_cover_ordered_adapters")

    for ex in examples:
        aid = ex.get("adapter_id")
        if ex.get("target_collection") != "user_data":
            errors.append(f"non_user_data_target:{aid}")
        env = ex.get("envelope", {})
        missing = required - set(env)
        if missing:
            errors.append(f"missing_v1_required_fields:{aid}:{sorted(missing)}")
        extra = set(env) - allowed_props
        if extra:
            errors.append(f"extra_v1_fields:{aid}:{sorted(extra)}")
        for uuid_field in ("source_id", "device_id", "observation_id"):
            val = env.get(uuid_field, "")
            if not isinstance(val, str) or not UUID_RE.fullmatch(val):
                errors.append(f"invalid_uuid:{aid}:{uuid_field}")
        if env.get("schema_version") != "1.0.0":
            errors.append(f"invalid_schema_version:{aid}")
        if env.get("catalog_id") is not None or env.get("match_confidence") is not None:
            errors.append(f"unverified_catalog_match_claimed:{aid}")
        quality = env.get("quality", {})
        if quality.get("state") not in {"observed", "partial", "unknown", "conflicting"}:
            errors.append(f"invalid_quality_state:{aid}")

    return errors


def verify_vendor_and_adapter_alignment(repo_root: Path, fixture: dict[str, Any]) -> list[str]:
    """Cross-check matrix rows against live repo adapter modules and pinned upstream fixtures."""
    errors: list[str] = []

    boinc_mod = load_module(
        "uad_e19_wp06_boinc_rpc",
        repo_root / "collectors" / "boinc" / "boinc-rpc-api-integration" / "boinc_rpc_client.py",
    )
    fah_mod = load_module(
        "uad_e19_wp06_fah_client",
        repo_root / "collectors" / "foldingathome" / "client.py",
    )
    osquery_policy = load_module(
        "uad_e19_wp06_osquery_policy",
        repo_root / "collectors" / "osquery" / "osquery-integration" / "osquery_policy.py",
    )

    e04_upstream = json.loads(
        (repo_root / "tests" / "fixtures" / "planning" / "e04" / "upstream.json").read_text(encoding="utf-8")
    )
    e05_upstream = json.loads(
        (repo_root / "tests" / "fixtures" / "planning" / "e05" / "upstream.json").read_text(encoding="utf-8")
    )
    fleet_assess = json.loads(
        (repo_root / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-architecture-assessment.json").read_text(
            encoding="utf-8"
        )
    )

    rows_by_id = {r["row_id"]: r for r in fixture["adapter_rows"]}

    # BOINC alignment
    boinc_row = rows_by_id["BOINC-GUI-RPC-READ"]
    if boinc_mod.PINNED_REVISION not in boinc_row["pinned_source_version"]:
        errors.append("boinc_pinned_revision_drift")
    expected_e04_allowed = {e["rpc"] for e in e04_upstream["allowlisted_rpcs"]}
    if not set(boinc_mod.ALLOWED_RPC_OPS) <= set(boinc_row["allowlisted_reads"]):
        errors.append("boinc_runtime_allowlist_missing_from_matrix")
    if set(boinc_row["allowlisted_reads"]) != expected_e04_allowed:
        errors.append("boinc_matrix_allowlist_differs_from_e04_upstream")
    if not set(boinc_mod.MUTATING_RPCS) <= set(boinc_row["denied_writes"]):
        errors.append("boinc_mutating_rpcs_missing_from_denied_writes")

    # Folding@home alignment
    fah_row = rows_by_id["FAH-BASTET-WS-READ"]
    if e05_upstream["pinned_revisions"]["fah_client_bastet"] not in fah_row["pinned_source_version"]:
        errors.append("fah_pinned_revision_drift")
    if fah_mod.BASTET_WEBSOCKET_ENDPOINT not in fah_row["read_surface"]:
        errors.append("fah_endpoint_mismatch")
    if not set(fah_mod.ALLOWED_READ_BRANCHES) <= set(fah_row["allowlisted_reads"]):
        errors.append("fah_read_branches_missing")
    if not set(fah_mod.FORBIDDEN_COMMANDS) <= set(fah_row["denied_writes"]):
        errors.append("fah_forbidden_commands_missing")
    if not set(fah_mod.FORBIDDEN_STATE_ACTIONS) <= set(fah_row["denied_writes"]):
        errors.append("fah_forbidden_state_actions_missing")

    # Fleet alignment
    fleet_row = rows_by_id["FLEET-REST-OBSERVER-INVENTORY"]
    fleet_gated = rows_by_id["FLEET-REST-GATED-SURFACES"]
    if fleet_assess["pins"]["fleet"] not in fleet_row["pinned_source_version"]:
        errors.append("fleet_pin_drift")
    fleet_allowed = set(fleet_row["allowlisted_reads"]) | set(fleet_gated["allowlisted_reads"])
    for cap in fleet_assess["capability_rows"]:
        if cap["source"] != "fleet":
            continue
        if cap["support_status"] in {"supported", "supported-with-gates"} and cap["operation"] not in fleet_allowed:
            errors.append(f"fleet_supported_op_missing:{cap['operation']}")
        if cap["support_status"] == "prohibited" and cap["operation"] not in set(fleet_row["denied_writes"]):
            errors.append(f"fleet_prohibited_op_missing:{cap['operation']}")

    # osquery alignment
    osq_row = rows_by_id["OSQUERY-ALLOWLISTED-TABLES"]
    if osquery_policy.OSQUERY_PIN != osq_row["pinned_source_version"]:
        errors.append("osquery_pin_drift")
    if set(osq_row["allowlisted_reads"]) != set(osquery_policy.TABLE_POLICIES):
        errors.append("osquery_allowlisted_tables_drift")

    # All evidence_bindings repo_path must exist
    for row in fixture["adapter_rows"]:
        for binding in row["evidence_bindings"]:
            p = repo_root / binding["repo_path"]
            if not p.is_file():
                errors.append(f"missing_evidence_binding_file:{row['row_id']}:{binding['repo_path']}")

    return errors


def evaluate_adapter_capability(fixture: dict[str, Any], query: dict[str, Any]) -> str:
    """Evaluate an adapter capability query fail-closed against the matrix fixture.

    Returns strictly one of ``"supported"``, ``"denied"``, or ``"unknown"``.
    Missing evidence, unlisted platforms, or drifted versions ALWAYS resolve to
    ``"unknown"``, never coerced to ``"supported"``.
    """
    if query.get("claim_workload_execution") or query.get("claim_undocumented_bypass"):
        raise IntegrationMatrixError("policy_violation", "passive workload execution or bypass forbidden")
    if query.get("claim_production_verified"):
        raise IntegrationMatrixError("policy_violation", "production verification cannot be claimed")
    if query.get("target_collection") in {"hardware_catalog", "software_catalog"}:
        unit_keys = set(query.get("projected_keys", [])) & FORBIDDEN_UNIT_KEYS_FOR_CATALOG
        if unit_keys:
            raise IntegrationMatrixError(
                "three_collections_violation",
                f"unit keys cannot project to catalog: {sorted(unit_keys)}",
            )

    if not query.get("evidence_present", False):
        return "unknown"

    adapter_id = query.get("adapter_id")
    version = query.get("pinned_source_version", query.get("source_version"))
    platform = query.get("platform")
    surface = query.get("surface")
    perm = query.get("permission_state", "granted_readonly")

    pins = {p["adapter_id"]: p for p in fixture.get("source_pins", [])}
    if adapter_id not in pins:
        return "unknown"
    pin = pins[adapter_id]
    if not isinstance(version, str) or not version:
        return "unknown"
    if version not in pin.get("accepted_versions", ()):
        return "unknown"

    plat_map = {
        (p["adapter_id"], p["platform"]): p["status"]
        for p in fixture.get("platform_permission_matrix", [])
    }
    plat_status = plat_map.get((adapter_id, platform), "unknown")

    rows = [r for r in fixture.get("adapter_rows", []) if r["adapter_id"] == adapter_id]
    denied_surfaces = {d for r in rows for d in r.get("denied_writes", [])}
    allowed_surfaces = {a for r in rows for a in r.get("allowlisted_reads", [])}

    if surface in denied_surfaces or perm == "permission_denied" or plat_status == "unsupported":
        return "denied"
    if plat_status == "unknown":
        return "unknown"
    if surface not in allowed_surfaces:
        return "unknown"
    if perm == "granted_readonly" and plat_status == "supported":
        return "supported"
    return "unknown"
