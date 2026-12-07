"""Offline stdlib-only verifier for UAD-E18-WP23-T01 (#1409) & ST01 (#1430).

Defines and verifies phase-ordered acceptance gates (PHASE-1 passive
BOINC/Folding@home -> PHASE-2 Fleet/osquery -> PHASE-3 unified inventory &
three collections -> PHASE-4 extended sources & platform boundaries) and
executes deterministic dry-runs over synthetic promotion packets:
  - Exact candidate revision binding across packet and all phase receipts
  - Fixture vs. approved-native coverage, pass/fail/not_run, accountable signoff
  - Missing required receipt holds promotion; out-of-order phase fails closed
  - Missing source permissions and unresolved licenses hold promotion cleanly
  - Unsupported native claims and emulator-labeled-native claims rejected
  - Missing consent proof and bundled/non-separate compute opt-in rejected
  - Preserved unresolved limitations, explicit unknowns, unsupported inputs
  - PostgreSQL three-collection separation and observation envelope v1.0.0
  - Doc-to-fixture parity against docs/quality/acceptance-checklist.md
"""
from __future__ import annotations

import copy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
from typing import Any

PHASE_SEQUENCE: tuple[dict[str, Any], ...] = (
    {
        "phase_id": "PHASE-1",
        "phase_order": 1,
        "prerequisites": (),
        "required_sources": ("boinc", "foldingathome"),
        "owner_role": "RELEASE_MANAGER",
    },
    {
        "phase_id": "PHASE-2",
        "phase_order": 2,
        "prerequisites": ("PHASE-1",),
        "required_sources": ("fleet", "osquery"),
        "owner_role": "RELEASE_MANAGER",
    },
    {
        "phase_id": "PHASE-3",
        "phase_order": 3,
        "prerequisites": ("PHASE-1", "PHASE-2"),
        "required_sources": ("boinc", "foldingathome", "fleet", "osquery"),
        "owner_role": "DATA_ARCHITECT",
    },
    {
        "phase_id": "PHASE-4",
        "phase_order": 4,
        "prerequisites": ("PHASE-1", "PHASE-2", "PHASE-3"),
        "required_sources": ("android", "apple-mdm", "snmp"),
        "owner_role": "MACOS_ENGINEER",
    },
)

PHASE_SPEC_BY_ID: dict[str, dict[str, Any]] = {
    spec["phase_id"]: spec for spec in PHASE_SEQUENCE
}

VALID_TIERS = frozenset({"F0", "F1", "F2", "F3"})
VALID_GRADES = frozenset(
    {"offline-synthetic", "offline-replay", "emulator", "approved-native"}
)
TIER_TO_GRADE: dict[str, str] = {
    "F0": "offline-synthetic",
    "F1": "offline-replay",
    "F2": "emulator",
    "F3": "approved-native",
}
VALID_ACTUAL_ENVS = frozenset({"offline", "emulator", "approved-native-host"})
VALID_PHASE_STATUSES = frozenset({"pass", "fail", "not_run"})
VALID_SIGNOFF_DECISIONS = frozenset({"approved", "held", "rejected"})
UNSUPPORTED_INPUT_STATUSES = frozenset(
    {
        "unsupported",
        "os-permission-limited",
        "requires-mdm",
        "requires-enterprise-enrollment",
        "requires-additional-collector",
    }
)
FORBIDDEN_CATALOG_UNIT_KEYS = frozenset(
    {
        "device_id",
        "device_uuid",
        "tenant_id",
        "user_id",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "serial_number",
        "unit_serial",
        "raw_value",
        "raw_payload",
        "mac_address",
        "hostname",
    }
)

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

HOLD_ONLY_PREFIXES = (
    "missing_required_receipt",
    "phase_not_run",
    "not_run_missing_reason",
    "not_run_missing_next_action",
    "missing_source_permission",
    "unresolved_license",
    "missing_signoff",
    "signoff_not_approved",
    "prerequisite_phase_held",
)


def sha256_prefixed(path: Path) -> str:
    """Return 'sha256:<hex>' digest of a file."""
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def _is_valid_utc_iso(value: Any) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value[:-1])
        return True
    except ValueError:
        return False


def parse_markdown_table(doc_text: str, block_name: str) -> list[dict[str, str]]:
    """Parse a pipe-delimited markdown table bounded by BEGIN/END HTML markers."""
    begin = f"<!-- BEGIN {block_name} -->"
    end = f"<!-- END {block_name} -->"
    if doc_text.count(begin) != 1 or doc_text.count(end) != 1:
        raise ValueError(f"Markdown block {block_name!r} missing or duplicated")
    block = doc_text.split(begin, 1)[1].split(end, 1)[0].strip()
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        raise ValueError(f"Markdown table {block_name!r} has fewer than 3 lines")

    def _split_row(row_line: str) -> list[str]:
        return [cell.strip().strip("`") for cell in row_line.strip("|").split("|")]

    headers = _split_row(lines[0])
    rows: list[dict[str, str]] = []
    for line in lines[2:]:
        cells = _split_row(line)
        if len(cells) != len(headers):
            raise ValueError(f"Row width mismatch in {block_name!r}: {line}")
        rows.append(dict(zip(headers, cells)))
    return rows


def verify_pinned_inputs(root: Path, pinned_inputs: dict[str, str]) -> list[str]:
    """Verify every pinned file exists and matches its SHA-256 digest."""
    errors: list[str] = []
    for rel_path, expected in sorted(pinned_inputs.items()):
        target = root / rel_path
        if not target.is_file():
            errors.append(f"missing_pinned_file:{rel_path}")
            continue
        if sha256_prefixed(target) != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}")
    return errors


def verify_doc_parity(
    checklist_text: str,
    fixture: dict[str, Any],
    source_matrix: dict[str, Any],
) -> list[str]:
    """Verify docs/quality/acceptance-checklist.md tables match fixture & source matrix."""
    errors: list[str] = []

    pinned_rows = parse_markdown_table(checklist_text, "pinned-inputs")
    doc_pins: dict[str, str] = {}
    for row in pinned_rows:
        m = re.search(r"\[([^\]]+)\]\(", row["Artifact Path"])
        key = (m.group(1) if m else row["Artifact Path"]).strip().strip("`")
        doc_pins[key] = row["SHA-256 Digest"]
    if doc_pins != fixture.get("pinned_inputs"):
        errors.append("pinned_inputs_doc_fixture_mismatch")

    phase_rows = parse_markdown_table(checklist_text, "phase-gates")
    doc_phase_ids = [row["Phase ID"] for row in phase_rows]
    expected_phase_ids = [spec["phase_id"] for spec in PHASE_SEQUENCE]
    if doc_phase_ids != expected_phase_ids:
        errors.append("phase_order_doc_mismatch")

    doc_sources_covered: set[str] = set()
    for row in phase_rows:
        for src in row["Required Sources"].split(","):
            cleaned = src.strip().strip("`")
            if cleaned:
                doc_sources_covered.add(cleaned)
    canonical_sources = {src["id"] for src in source_matrix.get("sources", [])}
    for src_id in sorted(canonical_sources - doc_sources_covered):
        errors.append(f"unmapped_source_in_checklist:{src_id}")

    rule_rows = parse_markdown_table(checklist_text, "gate-rules")
    if len(rule_rows) < 10:
        errors.append("incomplete_gate_rules_table")

    unsupported_rows = parse_markdown_table(checklist_text, "unsupported-dispositions")
    for row in unsupported_rows:
        if row["Counts As Pass"] != "false":
            errors.append(f"unsupported_counts_as_pass:{row['Platform / Input Status']}")

    scenario_rows = parse_markdown_table(checklist_text, "verification-scenarios")
    doc_scenarios = {
        row["Scenario ID"]: (row["Expected Decision"], row["Expected Promoted"])
        for row in scenario_rows
    }
    fixture_scenarios = {
        s["scenario_id"]: (
            s["expected_decision"],
            "true" if s["expected_promoted"] else "false",
        )
        for s in fixture.get("scenarios", [])
    }
    if doc_scenarios != fixture_scenarios:
        errors.append("scenario_table_doc_fixture_mismatch")

    return errors


def verify_three_collections_boundary(
    bundle: dict[str, Any],
    obs_schema: dict[str, Any],
) -> list[str]:
    """Verify PostgreSQL three-collection separation, payload lineage, and passive flags."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return ["missing_three_collections_boundary"]

    if bundle.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_violated:three_collections")
    if bundle.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_not_separate:three_collections")
    if bundle.get("operational_approval_granted") is not False:
        errors.append("operational_approval_forbidden:three_collections")

    observations = bundle.get("user_data_observations")
    if not isinstance(observations, list) or not observations:
        errors.append("invalid_observation_envelope:missing_user_data_observations")
    else:
        required_keys = set(obs_schema.get("required", ()))
        for idx, rec in enumerate(observations):
            if not isinstance(rec, dict) or not (required_keys <= rec.keys()):
                errors.append(f"invalid_observation_envelope:user_data[{idx}].missing_required")
                continue
            for uuid_field in ("source_id", "device_id", "observation_id"):
                val = rec.get(uuid_field)
                if not isinstance(val, str) or not UUID_RE.fullmatch(val):
                    errors.append(f"invalid_observation_envelope:user_data[{idx}].{uuid_field}")
            if rec.get("schema_version") != "1.0.0":
                errors.append(f"invalid_observation_envelope:user_data[{idx}].schema_version")
            if rec.get("catalog_id") is None and rec.get("match_confidence") is not None:
                errors.append(f"invalid_observation_envelope:user_data[{idx}].match_confidence")
            if not _is_valid_utc_iso(rec.get("observed_at")) or not _is_valid_utc_iso(
                rec.get("ingested_at")
            ):
                errors.append(f"invalid_observation_envelope:user_data[{idx}].timestamps")

    for collection_key in ("hardware_catalog_records", "software_catalog_records"):
        records = bundle.get(collection_key)
        if not isinstance(records, list) or not records:
            errors.append(f"missing_catalog_records:{collection_key}")
            continue
        for idx, rec in enumerate(records):
            if not isinstance(rec, dict):
                errors.append(f"invalid_catalog_record:{collection_key}[{idx}]")
                continue
            for key in sorted(FORBIDDEN_CATALOG_UNIT_KEYS):
                if key in rec:
                    errors.append(f"catalog_unit_leak:{collection_key}[{idx}].{key}")

    return errors


def _check_consent_proof(
    scope_label: str,
    consent: Any,
    errors: list[str],
) -> None:
    if not isinstance(consent, dict):
        errors.append(f"missing_consent_proof:{scope_label}")
        return
    if consent.get("passive_discovery_consent") is not True or not str(
        consent.get("consent_record_id", "")
    ).strip():
        errors.append(f"missing_consent_proof:{scope_label}")
    if consent.get("separate_opt_in_enforced") is not True:
        errors.append(f"compute_opt_in_not_separate:{scope_label}")
    if consent.get("compute_opt_in_granted") is True and not str(
        consent.get("compute_opt_in_record_id", "")
    ).strip():
        errors.append(f"compute_opt_in_not_separate:{scope_label}")
    if consent.get("passive_discovery_only") is not True:
        errors.append(f"passive_discovery_violated:{scope_label}")


def _check_signoff(
    phase_id: str,
    signoff: Any,
    author_id: str,
    status: Any,
    root: Path,
    errors: list[str],
) -> None:
    if not isinstance(signoff, dict):
        errors.append(f"missing_signoff:{phase_id}")
        return
    owner_role = str(signoff.get("owner_role", "")).strip()
    if not owner_role:
        errors.append(f"missing_signoff:{phase_id}")
    elif not (root / "prompts" / "roles" / f"{owner_role}.md").is_file():
        errors.append(f"unknown_owner_role:{phase_id}:{owner_role}")

    reviewer_kind = signoff.get("reviewer_kind")
    if reviewer_kind != "human":
        errors.append(f"ai_only_signoff_rejected:{phase_id}")

    reviewer_id = str(signoff.get("reviewer_id", "")).strip()
    if not reviewer_id:
        errors.append(f"missing_signoff:{phase_id}")
    elif author_id and reviewer_id == author_id:
        errors.append(f"self_approval_rejected:{phase_id}")

    if not _is_valid_utc_iso(signoff.get("signed_at")):
        errors.append(f"missing_signoff:{phase_id}")

    decision = signoff.get("decision")
    if decision not in VALID_SIGNOFF_DECISIONS or (
        status == "pass" and decision != "approved"
    ):
        errors.append(f"signoff_not_approved:{phase_id}")


def evaluate_phase_receipt(
    receipt: dict[str, Any],
    expected_spec: dict[str, Any],
    packet_candidate: dict[str, Any],
    root: Path,
    *,
    max_age_days: int = 30,
) -> list[str]:
    """Validate a single phase receipt against revision binding, coverage, permissions, licenses, consent, and signoff."""
    phase_id = expected_spec["phase_id"]
    errors: list[str] = []

    if receipt.get("receipt_present") is not True or not str(
        receipt.get("receipt_ref", "")
    ).strip():
        errors.append(f"missing_required_receipt:{phase_id}")
        return errors

    sha = receipt.get("receipt_sha256")
    if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
        errors.append(f"missing_required_receipt:{phase_id}")
        return errors

    # Candidate revision binding (ST01)
    rec_cand = receipt.get("candidate")
    if not isinstance(rec_cand, dict):
        errors.append(f"revision_binding_mismatch:{phase_id}")
    else:
        for key in ("version", "commit_sha", "artifact_digest"):
            if rec_cand.get(key) != packet_candidate.get(key):
                errors.append(f"revision_binding_mismatch:{phase_id}")
                break

    status = receipt.get("status")
    if status not in VALID_PHASE_STATUSES:
        errors.append(f"invalid_status:{phase_id}")
    elif status == "fail":
        errors.append(f"phase_failed:{phase_id}")
    elif status == "not_run":
        errors.append(f"phase_not_run:{phase_id}")
        if not str(receipt.get("reason", "")).strip():
            errors.append(f"not_run_missing_reason:{phase_id}")
        if not str(receipt.get("next_action", "")).strip():
            errors.append(f"not_run_missing_next_action:{phase_id}")

    # Coverage, grade integrity, and native-claim verification
    cov = receipt.get("coverage")
    if not isinstance(cov, dict):
        errors.append(f"invalid_coverage:{phase_id}")
    else:
        tier = cov.get("tier")
        grade = cov.get("evidence_grade")
        actual_env = cov.get("actual_environment")
        if tier not in VALID_TIERS:
            errors.append(f"invalid_tier:{phase_id}")
        if grade not in VALID_GRADES:
            errors.append(f"invalid_evidence_grade:{phase_id}")
        if tier in TIER_TO_GRADE and grade in VALID_GRADES and TIER_TO_GRADE[tier] != grade:
            errors.append(f"tier_grade_mismatch:{phase_id}")
        if actual_env not in VALID_ACTUAL_ENVS:
            errors.append(f"invalid_actual_environment:{phase_id}")

        if grade == "approved-native" and actual_env != "approved-native-host":
            errors.append(f"emulator_labeled_native:{phase_id}")
        if cov.get("native_claims_supported") is True and (
            actual_env != "approved-native-host" or tier != "F3"
        ):
            errors.append(f"unsupported_native_claim:{phase_id}")
        if cov.get("inferred_parity_claimed") is True:
            errors.append(f"inferred_parity_claimed:{phase_id}")

        age = cov.get("evidence_age_days")
        if status == "pass" and (
            isinstance(age, bool) or not isinstance(age, int) or age < 0 or age > max_age_days
        ):
            errors.append(f"stale_or_invalid_evidence:{phase_id}")

    # Accountable human signoff (skip decision-approved requirement if status == not_run)
    author_id = str(packet_candidate.get("author_id", "")).strip()
    if status != "not_run":
        _check_signoff(phase_id, receipt.get("signoff"), author_id, status, root, errors)
    else:
        signoff = receipt.get("signoff")
        if isinstance(signoff, dict) and signoff.get("reviewer_kind") != "human":
            errors.append(f"ai_only_signoff_rejected:{phase_id}")

    # Source permissions
    perms = {
        p.get("source_id"): p
        for p in receipt.get("source_permissions") or []
        if isinstance(p, dict)
    }
    for req_src in expected_spec["required_sources"]:
        entry = perms.get(req_src)
        if not entry or entry.get("permission_status") != "granted":
            errors.append(f"missing_source_permission:{phase_id}:{req_src}")

    # Licenses
    licenses = receipt.get("licenses") or []
    if not isinstance(licenses, list) or not licenses:
        errors.append(f"unresolved_license:{phase_id}:missing_licenses")
    else:
        for lic in licenses:
            if not isinstance(lic, dict):
                errors.append(f"unresolved_license:{phase_id}:invalid_entry")
                continue
            comp = str(lic.get("component", "unknown"))
            if lic.get("license_status") != "resolved" or not str(
                lic.get("spdx_id", "")
            ).strip():
                errors.append(f"unresolved_license:{phase_id}:{comp}")

    # Consent proof & separate compute opt-in
    _check_consent_proof(phase_id, receipt.get("consent_proof"), errors)

    # Unsupported inputs and preserved unresolved limitations
    unsupported_inputs = receipt.get("unsupported_inputs") or []
    for item in unsupported_inputs:
        if not isinstance(item, dict):
            continue
        input_id = str(item.get("input_id", "unknown"))
        if item.get("counts_as_pass") is not False or item.get("recorded_status") == "pass":
            errors.append(f"unsupported_marked_as_pass:{phase_id}:{input_id}")
        if item.get("input_status") not in UNSUPPORTED_INPUT_STATUSES:
            errors.append(f"invalid_unsupported_status:{phase_id}:{input_id}")

    unknown_fields = receipt.get("unknown_fields") or []
    limitations = receipt.get("unresolved_limitations") or []
    if (unknown_fields or unsupported_inputs) and not limitations:
        errors.append(f"limitations_stripped:{phase_id}")

    return errors


def _classify_decision(violations: list[str]) -> str:
    if not violations:
        return "accepted_synthetic_dry_run"
    for v in violations:
        prefix = v.split(":", 1)[0]
        if prefix not in HOLD_ONLY_PREFIXES:
            return "rejected"
    return "held"


def dry_run_promotion_packet(
    packet: dict[str, Any],
    root: Path,
    obs_schema: dict[str, Any],
    *,
    max_age_days: int = 30,
) -> dict[str, Any]:
    """Execute deterministic phase-ordered dry-run acceptance over a promotion packet."""
    violations: list[str] = []
    phase_results: list[dict[str, Any]] = []

    if packet.get("synthetic_only") is not True or packet.get("contains_real_pii_or_serials") is not False:
        violations.append("non_synthetic_packet:packet")
    if packet.get("operational_approval_granted") is not False:
        violations.append("operational_approval_forbidden:packet")
    if packet.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_violated:packet")
    if packet.get("compute_opt_in_granted") is not False:
        violations.append("compute_opt_in_not_separate:packet")

    candidate = packet.get("candidate") or {}
    commit_sha = str(candidate.get("commit_sha", ""))
    artifact_digest = str(candidate.get("artifact_digest", ""))
    if (
        not str(candidate.get("version", "")).strip()
        or not COMMIT_SHA_RE.fullmatch(commit_sha)
        or not SHA256_RE.fullmatch(artifact_digest)
    ):
        violations.append("invalid_candidate_revision:packet")

    _check_consent_proof("packet", packet.get("consent_proof"), violations)

    input_digests = packet.get("input_digests")
    if not isinstance(input_digests, dict) or not input_digests:
        violations.append("missing_input_digest:packet")
    else:
        violations.extend(verify_pinned_inputs(root, input_digests))

    violations.extend(
        verify_three_collections_boundary(
            packet.get("three_collections_boundary", {}),
            obs_schema,
        )
    )

    # Index phases by phase_id and detect duplicate/unknown/out-of-order entries
    raw_phases = packet.get("phases") or []
    phases_by_id: dict[str, dict[str, Any]] = {}
    for entry in raw_phases:
        if not isinstance(entry, dict):
            violations.append("invalid_phase_entry:packet")
            continue
        pid = entry.get("phase_id")
        if pid not in PHASE_SPEC_BY_ID:
            violations.append(f"unknown_phase:{pid}")
            continue
        if pid in phases_by_id:
            violations.append(f"duplicate_phase:{pid}")
            continue
        phases_by_id[pid] = entry

    passed_phases: set[str] = set()
    failed_or_rejected_phases: set[str] = set()
    held_phases: set[str] = set()

    for spec in PHASE_SEQUENCE:
        pid = spec["phase_id"]
        receipt = phases_by_id.get(pid)
        if receipt is None:
            err = f"missing_required_receipt:{pid}"
            violations.append(err)
            for prereq in spec["prerequisites"]:
                if prereq in failed_or_rejected_phases:
                    violations.append(f"phase_order_violation:{pid}:{prereq}")
                elif prereq in held_phases:
                    violations.append(f"prerequisite_phase_held:{pid}:{prereq}")
            held_phases.add(pid)
            phase_results.append(
                {
                    "phase_id": pid,
                    "status": "missing",
                    "errors": [err],
                    "promoted": False,
                }
            )
            continue

        phase_errors = evaluate_phase_receipt(
            receipt,
            spec,
            candidate,
            root,
            max_age_days=max_age_days,
        )

        # Enforce strict prerequisite phase order
        for prereq in spec["prerequisites"]:
            if prereq not in passed_phases:
                if prereq in failed_or_rejected_phases:
                    phase_errors.append(f"phase_order_violation:{pid}:{prereq}")
                else:
                    phase_errors.append(f"prerequisite_phase_held:{pid}:{prereq}")

        violations.extend(phase_errors)
        phase_decision = _classify_decision(phase_errors)
        if not phase_errors and receipt.get("status") == "pass":
            passed_phases.add(pid)
        elif phase_decision == "rejected":
            failed_or_rejected_phases.add(pid)
        else:
            held_phases.add(pid)

        phase_results.append(
            {
                "phase_id": pid,
                "status": receipt.get("status"),
                "errors": phase_errors,
                "promoted": not phase_errors,
            }
        )

    # Deduplicate violations preserving order
    unique_violations = list(dict.fromkeys(violations))
    decision = _classify_decision(unique_violations)

    return {
        "decision": decision,
        "promoted": decision == "accepted_synthetic_dry_run",
        "operational_approval_granted": False,
        "candidate": copy.deepcopy(candidate),
        "phase_results": phase_results,
        "violations": unique_violations,
    }


def apply_scenario_mutation(
    base_packet: dict[str, Any],
    mutation: str,
) -> dict[str, Any]:
    """Produce a deterministic mutated promotion packet for a named test scenario."""
    pkt = copy.deepcopy(base_packet)
    phases = {p["phase_id"]: p for p in pkt["phases"]}

    if mutation == "none":
        return pkt
    if mutation == "phase4_not_run":
        p4 = phases["PHASE-4"]
        p4["status"] = "not_run"
        p4["coverage"]["mode"] = "not_run"
        p4["reason"] = "Isolated F3 native hardware host not available in offline synthetic dry-run."
        p4["next_action"] = "Run F3 isolated native lab qualification before operational promotion."
        p4["signoff"]["decision"] = "held"
        return pkt
    if mutation == "missing_phase2_receipt":
        pkt["phases"] = [p for p in pkt["phases"] if p["phase_id"] != "PHASE-2"]
        return pkt
    if mutation == "missing_source_permission_phase2":
        for perm in phases["PHASE-2"]["source_permissions"]:
            if perm["source_id"] == "fleet":
                perm["permission_status"] = "missing"
        return pkt
    if mutation == "unresolved_license_phase1":
        for lic in phases["PHASE-1"]["licenses"]:
            if lic["component"] == "cbang-boundary-audit":
                lic["license_status"] = "unresolved"
        return pkt
    if mutation == "unsupported_native_claim_phase4":
        p4 = phases["PHASE-4"]
        p4["coverage"]["tier"] = "F3"
        p4["coverage"]["evidence_grade"] = "approved-native"
        p4["coverage"]["actual_environment"] = "emulator"
        p4["coverage"]["native_claims_supported"] = True
        return pkt
    if mutation == "missing_consent_proof":
        pkt["consent_proof"]["passive_discovery_consent"] = False
        pkt["consent_proof"]["consent_record_id"] = ""
        return pkt
    if mutation == "bundled_compute_opt_in":
        pkt["compute_opt_in_granted"] = True
        pkt["passive_discovery_only"] = False
        pkt["consent_proof"]["compute_opt_in_granted"] = True
        pkt["consent_proof"]["separate_opt_in_enforced"] = False
        pkt["consent_proof"]["passive_discovery_only"] = False
        return pkt
    if mutation == "revision_mismatch_phase3":
        phases["PHASE-3"]["candidate"]["commit_sha"] = "2" * 40
        return pkt
    if mutation == "out_of_order_phase2_fail":
        phases["PHASE-2"]["status"] = "fail"
        phases["PHASE-2"]["signoff"]["decision"] = "rejected"
        return pkt
    if mutation == "stripped_limitations_phase4":
        phases["PHASE-4"]["unresolved_limitations"] = []
        return pkt
    if mutation == "catalog_unit_leak":
        boundary = pkt["three_collections_boundary"]
        boundary["hardware_catalog_records"][0]["device_id"] = (
            "15941709-aeca-49bd-bad5-7bda6f21a620"
        )
        boundary["software_catalog_records"][0]["serial_number"] = "SYNTHETIC-SERIAL-001"
        return pkt

    raise ValueError(f"Unknown scenario mutation: {mutation!r}")


def verify_deliverable(root: Path) -> dict[str, Any]:
    """Run end-to-end verification of docs/quality/acceptance-checklist.md and fixture scenarios."""
    checklist_path = root / "docs" / "quality" / "acceptance-checklist.md"
    fixture_path = root / "tests" / "fixtures" / "quality" / "e18-wp23-promotion-packets.json"
    source_matrix_path = root / "project" / "source-matrix.yaml"
    obs_schema_path = root / "schemas" / "observations" / "v1.json"

    checklist_text = checklist_path.read_text(encoding="utf-8")
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    source_matrix = json.loads(source_matrix_path.read_text(encoding="utf-8"))
    obs_schema = json.loads(obs_schema_path.read_text(encoding="utf-8"))

    errors: list[str] = []
    errors.extend(verify_pinned_inputs(root, fixture["pinned_inputs"]))
    errors.extend(verify_doc_parity(checklist_text, fixture, source_matrix))

    base_packet = fixture["valid_passive_packet"]
    scenario_outcomes: list[dict[str, Any]] = []
    for scenario in fixture["scenarios"]:
        sid = scenario["scenario_id"]
        mutated = apply_scenario_mutation(base_packet, scenario["mutation"])
        res = dry_run_promotion_packet(
            mutated,
            root,
            obs_schema,
            max_age_days=fixture["max_evidence_age_days"],
        )
        if res["decision"] != scenario["expected_decision"]:
            errors.append(
                f"scenario_decision_mismatch:{sid}:got={res['decision']}:expected={scenario['expected_decision']}"
            )
        if res["promoted"] != scenario["expected_promoted"]:
            errors.append(f"scenario_promoted_mismatch:{sid}")
        if res["violations"] != scenario["expected_violations"]:
            errors.append(
                f"scenario_violations_mismatch:{sid}:got={res['violations']}:expected={scenario['expected_violations']}"
            )
        scenario_outcomes.append(
            {
                "scenario_id": sid,
                "decision": res["decision"],
                "promoted": res["promoted"],
                "violations": res["violations"],
            }
        )

    return {
        "valid": not errors,
        "errors": errors,
        "phase_count": len(PHASE_SEQUENCE),
        "scenario_count": len(scenario_outcomes),
        "scenario_outcomes": scenario_outcomes,
    }
