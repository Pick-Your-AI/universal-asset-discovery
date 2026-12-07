"""Executable verifier for template provenance, migration, and stale detection (UAD-E19-WP20-T01 / #1466).

Stdlib-only Python 3.12+ verifier covering:
  - Normative markdown table extraction and doc-to-fixture parity checks for
    docs/agents/prompt-versions.md against
    tests/fixtures/agents/e19-wp20-prompt-versions.json.
  - Mermaid lifecycle diagram label inspection and SHA-256 pinned input checks.
  - Template provenance validation (semver, exact UTF-8 byte digest, byte length,
    compatible role schema, prior version chain, rollback target, unverified_fields).
  - Deterministic non-executing placeholder rendering of old/new test templates.
  - Exact-digest handoff pinning (rejecting mutable refs and digest mismatches).
  - Evidence-preserving compatible rollback and fail-closed refusal for breaking
    cross-schema rollbacks and historical evidence mutations.
  - Stale-template detection and golden replay (ST01): invalidating saved digests
    before use on any substituted byte and surfacing structured diffs.
  - Three-collection (`user_data`, `hardware_catalog`, `software_catalog`) and
    passive-only (`compute_opt_in: false`) architectural boundary enforcement.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import difflib
import hashlib
from pathlib import Path
import re
from typing import Any

REQUIRED_TABLES = (
    "pinned-sources",
    "provenance-fields",
    "template-registry",
    "migration-policy",
    "stale-detection-rules",
    "verification-scenarios",
)

SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
SHA256_PIN_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PLACEHOLDER_RE = re.compile(r"\{\{([a-z0-9_]+)\}\}")

FORBIDDEN_UNIT_OR_TENANT_KEYS = frozenset(
    {
        "tenant_id",
        "user_id",
        "device_id",
        "device_uuid",
        "enrollment_id",
        "observation_id",
        "installation_id",
        "hostname",
        "mac_address",
        "asset_tag",
        "system_uuid",
        "smbios_uuid",
        "raw_value",
        "raw_payload",
        "serial_number",
        "unit_serial",
    }
)

FORBIDDEN_WORKLOAD_KEYS = frozenset(
    {
        "command",
        "exec",
        "execute",
        "run_workload",
        "start_workload",
        "workload",
        "attach_project",
        "enable_compute",
        "run_benchmarks",
    }
)


def sha256_bytes(data: bytes) -> str:
    """Return canonical sha256:<hex> digest for exact bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse strict MAJOR.MINOR.PATCH semantic version or raise ValueError."""
    if not isinstance(version, str):
        raise ValueError("semver_must_be_string")
    match = SEMVER_RE.fullmatch(version.strip())
    if match is None:
        raise ValueError(f"invalid_semver:{version}")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def parse_markdown_table(markdown_text: str, marker: str) -> list[dict[str, str]]:
    """Extract a marker-delimited markdown table as a list of normalized row dicts."""
    begin = f"<!-- BEGIN {marker} -->"
    end = f"<!-- END {marker} -->"
    if markdown_text.count(begin) != 1 or markdown_text.count(end) != 1:
        raise ValueError(f"Missing or duplicate markdown table markers for '{marker}'")
    block = markdown_text.split(begin, 1)[1].split(end, 1)[0]
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("|")]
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


def extract_mermaid_block(markdown_text: str) -> str:
    """Return the first mermaid diagram block from markdown_text."""
    match = re.search(r"```mermaid\s*(.*?)```", markdown_text, flags=re.DOTALL)
    if match is None:
        raise ValueError("Missing mermaid diagram block")
    return match.group(1)


def verify_pinned_inputs(root: Path, fixture: dict[str, Any]) -> list[str]:
    """Verify every pinned input exists inside root and matches its SHA-256."""
    errors: list[str] = []
    pinned = fixture.get("pinned_inputs")
    if not isinstance(pinned, list) or not pinned:
        return ["pinned_inputs_missing"]
    root_resolved = root.resolve()
    for entry in pinned:
        rel_path = str(entry.get("path", ""))
        expected = str(entry.get("sha256", ""))
        target = (root / rel_path).resolve()
        if not target.is_file() or not target.is_relative_to(root_resolved):
            errors.append(f"pinned_input_missing:{rel_path}")
            continue
        actual = sha256_bytes(target.read_bytes())
        if actual != expected:
            errors.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return errors


def verify_diagram_labels(markdown_text: str, required_labels: dict[str, str]) -> list[str]:
    """Verify the mermaid lifecycle diagram contains all required labels."""
    mermaid = extract_mermaid_block(markdown_text)
    errors: list[str] = []
    for key, label in required_labels.items():
        if label not in mermaid:
            errors.append(f"missing_diagram_label:{key}:{label}")
    return errors


def verify_doc_parity(markdown_text: str, fixture: dict[str, Any]) -> list[str]:
    """Verify markdown tables in docs/agents/prompt-versions.md match the fixture."""
    errors: list[str] = []
    for marker in REQUIRED_TABLES:
        try:
            parse_markdown_table(markdown_text, marker)
        except ValueError as exc:
            errors.append(str(exc))
    if errors:
        return errors

    errors.extend(verify_diagram_labels(markdown_text, fixture.get("diagram_required_labels", {})))

    pinned_rows = parse_markdown_table(markdown_text, "pinned-sources")
    doc_pins = {row["Pinned Input Path"]: row["SHA-256 Digest"] for row in pinned_rows}
    fix_pins = {entry["path"]: entry["sha256"] for entry in fixture["pinned_inputs"]}
    if doc_pins != fix_pins:
        errors.append("pinned_sources_table_mismatch")

    field_rows = parse_markdown_table(markdown_text, "provenance-fields")
    if [row["Field"] for row in field_rows] != fixture["provenance_schema_spec"]["required_fields"]:
        errors.append("provenance_fields_table_mismatch")

    reg_rows = parse_markdown_table(markdown_text, "template-registry")
    doc_reg = {
        (row["Template ID"], row["SemVer"]): (
            row["Status"],
            row["Role Schema"],
            row["Exact Content SHA-256"],
            row["Byte Length"],
        )
        for row in reg_rows
    }
    fix_reg = {
        (entry["template_id"], entry["semver"]): (
            entry["status"],
            entry["role_schema_version"],
            entry["content_sha256"],
            str(entry["byte_length"]),
        )
        for entry in fixture["template_registry"]
    }
    if doc_reg != fix_reg:
        errors.append("template_registry_table_mismatch")

    mig_rows = parse_markdown_table(markdown_text, "migration-policy")
    doc_mig = {
        row["Policy ID"]: (
            row["Transition"],
            row["Role Schema Change"],
            row["Disposition"],
            row["Rollback Allowed"],
            row["Evidence Ledger Rule"],
        )
        for row in mig_rows
    }
    fix_mig = {
        entry["policy_id"]: (
            entry["transition"],
            entry["role_schema_change"],
            entry["disposition"],
            "true" if entry["rollback_allowed"] else "false",
            entry["evidence_rule"],
        )
        for entry in fixture["migration_policies"]
    }
    if doc_mig != fix_mig:
        errors.append("migration_policy_table_mismatch")

    stale_rows = parse_markdown_table(markdown_text, "stale-detection-rules")
    doc_stale = {
        row["Rule ID"]: (row["Disposition"], row["Saved Digest Valid"])
        for row in stale_rows
    }
    fix_stale = {
        entry["rule_id"]: (
            entry["disposition"],
            "true" if entry["saved_digest_valid"] else "false",
        )
        for entry in fixture["stale_detection_rules"]
    }
    if doc_stale != fix_stale:
        errors.append("stale_detection_rules_table_mismatch")

    scen_rows = parse_markdown_table(markdown_text, "verification-scenarios")
    doc_scen = {
        row["Scenario ID"]: (row["Verification Scope"], row["Expected Outcome"])
        for row in scen_rows
    }
    fix_scen = {
        entry["scenario_id"]: (entry["title"], entry["expected_outcome"])
        for entry in fixture["verification_scenarios"]
    }
    if doc_scen != fix_scen:
        errors.append("verification_scenarios_table_mismatch")

    return errors


def render_template(template_text: str, context: dict[str, Any]) -> bytes:
    """Deterministically substitute {{key}} placeholders without executing inputs."""
    if not isinstance(template_text, str) or not template_text:
        raise ValueError("template_text_missing")
    if not isinstance(context, dict):
        raise ValueError("render_context_must_be_dict")

    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in context:
            raise KeyError(f"missing_template_variable:{key}")
        value = context[key]
        if not isinstance(value, (str, int)):
            raise ValueError(f"unsupported_variable_type:{key}")
        rendered_val = str(value)
        if "{{" in rendered_val or "}}" in rendered_val:
            raise ValueError(f"nested_placeholder_forbidden:{key}")
        return rendered_val

    rendered = PLACEHOLDER_RE.sub(replace, template_text)
    return rendered.encode("utf-8")


def validate_provenance_record(
    record: dict[str, Any],
    spec: dict[str, Any],
) -> list[str]:
    """Validate a template provenance record fail-closed against spec and exact bytes."""
    errors: list[str] = []
    for field_name in spec.get("required_fields", []):
        if field_name not in record:
            errors.append(f"missing_field:{field_name}")
    if errors:
        return errors

    if not isinstance(record["template_id"], str) or not record["template_id"]:
        errors.append("invalid_template_id")

    try:
        current_ver = parse_semver(record["semver"])
    except ValueError as exc:
        errors.append(str(exc))
        current_ver = None

    template_text = record.get("template_text")
    if not isinstance(template_text, str) or not template_text:
        errors.append("template_text_missing")
    else:
        raw_bytes = template_text.encode("utf-8")
        actual_sha = sha256_bytes(raw_bytes)
        if record["content_sha256"] != actual_sha:
            errors.append(f"content_digest_mismatch:{actual_sha}!={record['content_sha256']}")
        if record["byte_length"] != len(raw_bytes):
            errors.append(f"byte_length_mismatch:{len(raw_bytes)}!={record['byte_length']}")

    if not SHA256_PIN_RE.fullmatch(str(record["handoff_digest_pin"])):
        errors.append("invalid_handoff_digest_pin")
    elif record["handoff_digest_pin"] != record["content_sha256"]:
        errors.append("handoff_pin_content_mismatch")

    if record["role_schema_version"] not in spec["allowed_role_schemas"]:
        errors.append(f"unknown_role_schema:{record['role_schema_version']}")

    roles = record["compatible_roles"]
    allowed_roles = set(spec["allowed_roles"])
    if not isinstance(roles, list) or not roles or not set(roles) <= allowed_roles:
        errors.append("invalid_compatible_roles")

    priors = record["prior_versions"]
    if not isinstance(priors, list):
        errors.append("invalid_prior_versions")
    else:
        for prior in priors:
            if not isinstance(prior, dict):
                errors.append("invalid_prior_entry")
                continue
            try:
                prior_ver = parse_semver(prior.get("semver", ""))
                if current_ver is not None and prior_ver >= current_ver:
                    errors.append(f"prior_version_not_older:{prior.get('semver')}")
            except ValueError as exc:
                errors.append(str(exc))
            if not SHA256_PIN_RE.fullmatch(str(prior.get("content_sha256", ""))):
                errors.append("invalid_prior_digest")
            if prior.get("compatibility") not in spec["allowed_compatibility_modes"]:
                errors.append(f"unknown_compatibility_mode:{prior.get('compatibility')}")

    unverified = record["unverified_fields"]
    if not isinstance(unverified, list):
        errors.append("invalid_unverified_fields")

    return errors


def create_handoff_pin(
    record: dict[str, Any],
    commit_sha: str,
    rendered_bytes: bytes,
    manifest_digest: str | None = None,
) -> dict[str, Any]:
    """Build an exact-digest handoff pin or fail closed on mutable/mismatched refs."""
    if not isinstance(commit_sha, str) or not COMMIT_SHA_RE.fullmatch(commit_sha):
        raise ValueError("invalid_commit_sha")
    if not SHA256_PIN_RE.fullmatch(str(record.get("content_sha256", ""))):
        raise ValueError("mutable_reference_forbidden")
    rendered_sha = sha256_bytes(rendered_bytes)
    if manifest_digest is not None and manifest_digest != rendered_sha:
        raise ValueError("manifest_digest_mismatch")
    return {
        "template_id": record["template_id"],
        "template_semver": record["semver"],
        "template_content_sha256": record["content_sha256"],
        "rendered_sha256": rendered_sha,
        "role_schema_version": record["role_schema_version"],
        "commit_sha": commit_sha,
        "evidence_ledger_mode": "append_only",
    }


def verify_handoff_pin(
    pin: dict[str, Any],
    registry: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, Any]:
    """Verify a handoff pin against exact registered template bytes."""
    tid = str(pin.get("template_id", ""))
    ver = str(pin.get("template_semver", ""))
    ref = str(pin.get("template_content_sha256", ""))
    if not SHA256_PIN_RE.fullmatch(ref):
        return {"disposition": "refused", "reason": "mutable_reference_forbidden"}
    key = (tid, ver)
    if key not in registry:
        return {"disposition": "refused", "reason": "unknown_template_version"}
    rec = registry[key]
    actual_sha = sha256_bytes(rec["template_text"].encode("utf-8"))
    if ref != actual_sha or ref != rec["content_sha256"]:
        return {"disposition": "refused", "reason": "template_digest_mismatch"}
    if pin.get("role_schema_version") != rec["role_schema_version"]:
        return {"disposition": "refused", "reason": "role_schema_mismatch"}
    if not COMMIT_SHA_RE.fullmatch(str(pin.get("commit_sha", ""))):
        return {"disposition": "refused", "reason": "invalid_commit_sha"}
    return {
        "disposition": "accepted",
        "reason": "exact_digest_verified",
        "template_id": tid,
        "semver": ver,
        "content_sha256": actual_sha,
    }


def detect_stale_template(
    requested_version: str,
    requested_digest: str,
    saved_manifest_digest: str,
    rendered_bytes: bytes,
    expected_golden_bytes: bytes,
) -> dict[str, Any]:
    """Compare requested pin, saved manifest digest, and actual rendered bytes.

    Any single substituted byte or digest discrepancy invalidates the saved
    digest before use and surfaces a structured diff.
    """
    actual_digest = sha256_bytes(rendered_bytes)
    golden_digest = sha256_bytes(expected_golden_bytes)
    golden_match = rendered_bytes == expected_golden_bytes

    reasons: list[str] = []
    if not SHA256_PIN_RE.fullmatch(requested_digest):
        reasons.append("mutable_requested_digest")
    if not SHA256_PIN_RE.fullmatch(saved_manifest_digest):
        reasons.append("mutable_saved_manifest_digest")
    if actual_digest != golden_digest:
        reasons.append("rendered_bytes_differ_from_golden")
    if saved_manifest_digest != actual_digest:
        reasons.append("saved_manifest_digest_mismatch")
    if saved_manifest_digest != golden_digest:
        reasons.append("saved_manifest_stale_against_golden")

    diff_text = ""
    byte_delta = len(rendered_bytes) - len(expected_golden_bytes)
    if not golden_match:
        expected_lines = expected_golden_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
        actual_lines = rendered_bytes.decode("utf-8", errors="replace").splitlines(keepends=True)
        diff_text = "".join(
            difflib.unified_diff(
                expected_lines,
                actual_lines,
                fromfile=f"requested/{requested_version}/golden",
                tofile="rendered/actual",
            )
        )

    valid = len(reasons) == 0
    return {
        "status": "valid" if valid else "invalidated_before_use",
        "saved_digest_valid": valid,
        "usable": valid,
        "golden_match": golden_match,
        "requested_version": requested_version,
        "requested_digest": requested_digest,
        "saved_manifest_digest": saved_manifest_digest,
        "actual_digest": actual_digest,
        "golden_digest": golden_digest,
        "byte_delta": byte_delta,
        "reasons": reasons,
        "unified_diff": diff_text,
    }


@dataclass
class PromptVersionStore:
    """In-memory prompt version registry with append-only evidence and compatible rollback."""

    spec: dict[str, Any]
    registry: dict[tuple[str, str], dict[str, Any]]
    evidence_ledger: dict[str, dict[str, Any]] = field(default_factory=dict)
    active_versions: dict[str, str] = field(default_factory=dict)
    migration_log: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_fixture(cls, fixture: dict[str, Any]) -> PromptVersionStore:
        registry: dict[tuple[str, str], dict[str, Any]] = {}
        active: dict[str, str] = {}
        for entry in fixture["template_registry"]:
            rec = copy.deepcopy(entry)
            registry[(rec["template_id"], rec["semver"])] = rec
            if rec.get("status") == "active":
                active[rec["template_id"]] = rec["semver"]
        ledger = {
            ev["evidence_id"]: copy.deepcopy(ev)
            for ev in fixture.get("initial_evidence_ledger", [])
        }
        return cls(
            spec=copy.deepcopy(fixture["provenance_schema_spec"]),
            registry=registry,
            evidence_ledger=ledger,
            active_versions=active,
        )

    def validate_all_records(self) -> list[str]:
        errors: list[str] = []
        for (tid, ver), rec in self.registry.items():
            for err in validate_provenance_record(rec, self.spec):
                errors.append(f"{tid}@{ver}:{err}")
        return errors

    def attempt_rewrite_evidence(self, evidence_id: str, new_payload: dict[str, Any]) -> dict[str, Any]:
        """Refuse any attempt to mutate historical evidence in place."""
        if evidence_id in self.evidence_ledger:
            return {
                "disposition": "refused",
                "reason": "evidence_mutation_forbidden",
                "evidence_id": evidence_id,
                "old_evidence_rewritten": False,
            }
        return {"disposition": "refused", "reason": "unknown_evidence_id", "old_evidence_rewritten": False}

    def rollback(
        self,
        template_id: str,
        target_version: str | None = None,
    ) -> dict[str, Any]:
        """Select the previous compatible template without rewriting old evidence."""
        current_ver = self.active_versions.get(template_id)
        if not current_ver or (template_id, current_ver) not in self.registry:
            return {"disposition": "refused", "reason": "unknown_active_template"}

        current_rec = self.registry[(template_id, current_ver)]
        priors = current_rec.get("prior_versions", [])
        compatible = [
            p
            for p in priors
            if p.get("compatibility") == "backward_compatible"
            and p.get("role_schema_version") == current_rec["role_schema_version"]
        ]
        if target_version is not None:
            compatible = [p for p in compatible if p.get("semver") == target_version]

        if not compatible:
            return {
                "disposition": "refused",
                "reason": "incompatible_rollback_refused",
                "from_version": current_ver,
                "target_version": target_version,
                "old_evidence_rewritten": False,
            }

        chosen = sorted(compatible, key=lambda p: parse_semver(p["semver"]))[-1]
        chosen_key = (template_id, chosen["semver"])
        if chosen_key not in self.registry:
            return {
                "disposition": "refused",
                "reason": "template_bytes_missing",
                "old_evidence_rewritten": False,
            }

        target_rec = self.registry[chosen_key]
        actual_sha = sha256_bytes(target_rec["template_text"].encode("utf-8"))
        if actual_sha != chosen["content_sha256"] or actual_sha != target_rec["content_sha256"]:
            return {
                "disposition": "refused",
                "reason": "rollback_digest_mismatch",
                "old_evidence_rewritten": False,
            }

        evidence_before = copy.deepcopy(self.evidence_ledger)
        self.active_versions[template_id] = chosen["semver"]
        event = {
            "action": "rollback",
            "disposition": "accepted",
            "template_id": template_id,
            "from_version": current_ver,
            "to_version": chosen["semver"],
            "selected_digest": actual_sha,
            "role_schema_version": target_rec["role_schema_version"],
            "preserved_evidence_ids": sorted(self.evidence_ledger.keys()),
            "old_evidence_rewritten": self.evidence_ledger != evidence_before,
        }
        self.migration_log.append(event)
        return event


def replay_golden_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Replay a golden ST01 case against rendered template bytes and saved manifest."""
    case = next(
        (c for c in fixture["golden_validation_cases"] if c["case_id"] == case_id),
        None,
    )
    if case is None:
        raise KeyError(f"unknown_golden_case:{case_id}")

    by_ver = {
        rec["semver"]: rec
        for rec in fixture["template_registry"]
        if rec["template_id"] == "tmpl-task-agent-synthetic"
    }
    requested_rec = by_ver[case["requested_version"]]
    actual_source_rec = by_ver[case["actual_source_version"]]

    golden_bytes = render_template(
        requested_rec["template_text"],
        requested_rec["render_context"],
    )
    actual_rendered_bytes = render_template(
        actual_source_rec["template_text"],
        actual_source_rec["render_context"],
    )

    sub = case.get("byte_substitution")
    if isinstance(sub, dict):
        text = actual_rendered_bytes.decode("utf-8")
        assert sub["old"] in text, "substitution target missing in rendered output"
        actual_rendered_bytes = text.replace(sub["old"], sub["new"], 1).encode("utf-8")

    return detect_stale_template(
        requested_version=case["requested_version"],
        requested_digest=case["requested_template_sha256"],
        saved_manifest_digest=case["saved_manifest_digest"],
        rendered_bytes=actual_rendered_bytes,
        expected_golden_bytes=golden_bytes,
    )


def _contains_forbidden_key(obj: Any, forbidden: frozenset[str]) -> str | None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            key_lower = str(key).lower()
            if key_lower in forbidden or "serial" in key_lower:
                return str(key)
            nested = _contains_forbidden_key(val, forbidden)
            if nested is not None:
                return nested
    elif isinstance(obj, list):
        for item in obj:
            nested = _contains_forbidden_key(item, forbidden)
            if nested is not None:
                return nested
    return None


def validate_collection_and_compute_boundary(
    target_collection: str,
    payload: dict[str, Any],
    compute_opt_in: bool = False,
) -> dict[str, Any]:
    """Enforce user_data vs catalog separation and separate compute opt-in."""
    if target_collection not in ("user_data", "hardware_catalog", "software_catalog"):
        return {"disposition": "refused", "reason": "unknown_collection"}
    if _contains_forbidden_key(payload, FORBIDDEN_WORKLOAD_KEYS) is not None or compute_opt_in:
        return {"disposition": "refused", "reason": "compute_opt_in_required"}
    if target_collection in ("hardware_catalog", "software_catalog"):
        unit_key = _contains_forbidden_key(payload, FORBIDDEN_UNIT_OR_TENANT_KEYS)
        if unit_key is not None:
            return {"disposition": "refused", "reason": "catalog_unit_leak_refused", "key": unit_key}
    if target_collection == "user_data":
        if payload.get("catalog_id") is None and payload.get("match_confidence") is not None:
            return {"disposition": "refused", "reason": "unmatched_confidence_must_be_null"}
    return {"disposition": "accepted", "reason": "ok", "target_collection": target_collection}
